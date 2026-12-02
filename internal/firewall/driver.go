package firewall

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// Driver operates on one explicitly owned chain at a time. It never flushes
// a table or deletes by rule number. The integrated caller must hold flock,
// journal the exact owned specs, and protect the affected traffic.
type Driver struct{ Runner systemio.Runner }

type Observation struct {
	Exists bool `json:"exists"`
	PrefixLength int `json:"prefix_length"`
	Complete bool `json:"complete"`
	Attached bool `json:"attached"`
	First bool `json:"first"`
	Position int `json:"position,omitempty"`
}

func(c Chain) Validate()error{return validateSpec(c)}

func validateSpec(c Chain)error{
	valid:=false
	switch c.Binary+"/"+c.Table+"/"+c.Parent{
	case "iptables/filter/FORWARD":
		valid=c.Name=="NX4FA"||c.Name=="NX4FB"||c.Name=="NX4TX"
	case "ip6tables/filter/FORWARD":
		valid=c.Name=="NX6FA"||c.Name=="NX6FB"||c.Name=="NX6TX"
	case "ip6tables/mangle/PREROUTING":
		valid=c.Name=="NX6MA"||c.Name=="NX6MB"
	}
	if !valid{return fmt.Errorf("unknown Nexus chain descriptor")}
	for _,r:=range c.Rules{if _,err:=canonical(r);err!=nil{return err}}
	return nil
}

// canonical recognizes only the small emitted rule grammar. iptables -S may
// reorder matches and normalize IP/MAC spelling; extra matches are rejected.
func canonical(args []string)(string,error){
	values:=map[string]string{}
	neg:=false
	for i:=0;i<len(args);i++{
		k:=args[i]
		if k=="!"{
			if neg||i+1>=len(args)||args[i+1]!="-o"{return "",fmt.Errorf("unexpected negation")}
			neg=true;continue
		}
		switch k{
		case "-i","-o","-d","-m","--mac-source","-j","--set-xmark":
		default:return "",fmt.Errorf("unknown rule token %q",k)
		}
		if i+1>=len(args){return "",fmt.Errorf("missing value for %s",k)}
		if _,exists:=values[k];exists{return "",fmt.Errorf("duplicate token %s",k)}
		i++;v:=args[i]
		switch k{
		case "-i","-o":
			if !ifacePattern.MatchString(v){return "",fmt.Errorf("invalid interface")}
			if k=="-o"&&neg{v="!"+v;neg=false}
		case "-m":
			if v!="mac"{return "",fmt.Errorf("unexpected match module")}
		case "--mac-source":
			m,err:=net.ParseMAC(v);if err!=nil||len(m)!=6{return "",fmt.Errorf("invalid MAC")};v=strings.ToUpper(m.String())
		case "-d":
			p,err:=netip.ParsePrefix(v)
			if err!=nil{
				a,e:=netip.ParseAddr(v);if e!=nil{return "",fmt.Errorf("invalid destination")}
				p=netip.PrefixFrom(a,a.BitLen())
			}
			if p!=p.Masked()||p.Addr().Is4In6()||p.Addr().Zone()!=""{return "",fmt.Errorf("invalid destination prefix")}
			v=p.String()
		case "-j":
			if v!="DROP"&&v!="RETURN"&&v!="MARK"{return "",fmt.Errorf("unknown target")}
		case "--set-xmark":
			parts:=strings.Split(v,"/")
			if len(parts)!=2{return "",fmt.Errorf("invalid mark")}
			n,e:=strconv.ParseUint(parts[0],0,32);m,e2:=strconv.ParseUint(parts[1],0,32)
			if e!=nil||e2!=nil||m!=0xf0000||n<0x10000||n>0x60000||n%0x10000!=0{return "",fmt.Errorf("invalid mark/mask")}
			v=fmt.Sprintf("0x%x/0x%x",n,m)
		}
		values[k]=v
	}
	if neg||values["-i"]==""||values["-m"]!="mac"||values["--mac-source"]==""||values["-j"]==""||
		(values["-j"]=="MARK")!=(values["--set-xmark"]!=""){
		return "",fmt.Errorf("incomplete Nexus rule")
	}
	var out []string
	for _,k:=range []string{"-i","-o","-d","-m","--mac-source","-j","--set-xmark"}{
		if v,ok:=values[k];ok{out=append(out,k,v)}
	}
	return strings.Join(out," "),nil
}

func (d Driver) run(ctx context.Context,c Chain,args ...string)(string,error){
	if d.Runner==nil{return "",fmt.Errorf("nil firewall runner")}
	return d.Runner.Run(ctx,c.Binary,append([]string{"-t",c.Table},args...)...)
}

// Inspect reads the entire table to prove absence or exact prefix of the
// intended chain, plus all references. Failure is not proof of absence.
func (d Driver) Inspect(ctx context.Context,c Chain)(Observation,error){
	var out Observation
	if err:=validateSpec(c);err!=nil{return out,err}
	raw,err:=d.run(ctx,c,"-S");if err!=nil{return out,err}
	return InspectTable(c,raw)
}

// InspectTable applies the same strict grammar to one captured table.
// Reusing a capture avoids comparing chains read at different instants.
func InspectTable(c Chain,raw string)(Observation,error){
	var out Observation
	if err:=validateSpec(c);err!=nil{return out,err}
	if strings.TrimSpace(raw)==""{return out,fmt.Errorf("empty table observation")}
	parentSeen:=false
	parentRows:=0
	for _,line:=range strings.Split(raw,"\n"){
		f:=strings.Fields(line)
		if len(f)==0{continue}
		if len(f)<2{return out,fmt.Errorf("malformed table row")}
		switch f[0]{
		case "-P":
			if len(f)!=3{return out,fmt.Errorf("malformed policy")}
			if f[1]==c.Parent{parentSeen=true}
			if f[1]==c.Name{return out,fmt.Errorf("owned name is native policy")}
		case "-N":
			if len(f)!=2{return out,fmt.Errorf("malformed chain declaration")}
			if f[1]==c.Name{if out.Exists{return out,fmt.Errorf("duplicate chain declaration")};out.Exists=true}
		case "-A":
			if len(f)<4{return out,fmt.Errorf("malformed rule")}
			if f[1]==c.Parent{parentRows++}
			for i:=2;i+1<len(f);i++{
				if (f[i]=="-j"||f[i]=="--jump"||f[i]=="-g"||f[i]=="--goto")&&f[i+1]==c.Name{
					if f[1]!=c.Parent||len(f)!=4||f[2]!="-j"||out.Attached{return out,fmt.Errorf("foreign/duplicate reference to %s",c.Name)}
					out.Attached=true;out.First=parentRows==1;out.Position=parentRows
				}
			}
			if f[1]==c.Name{
				if out.PrefixLength>=len(c.Rules){return out,fmt.Errorf("unexpected extra rule in %s",c.Name)}
				got,e:=canonical(f[2:]);if e!=nil{return out,e}
				want,e:=canonical(c.Rules[out.PrefixLength]);if e!=nil{return out,e}
				if got!=want{return out,fmt.Errorf("foreign or reordered rule in %s",c.Name)}
				out.PrefixLength++
			}
		default:return out,fmt.Errorf("unexpected table row")
		}
	}
	if !parentSeen{return out,fmt.Errorf("native parent %s missing",c.Parent)}
	if !out.Exists && (out.Attached||out.PrefixLength!=0){return out,fmt.Errorf("inconsistent chain declaration")}
	out.Complete=out.Exists&&out.PrefixLength==len(c.Rules)
	return out,nil
}

func (d Driver) Stage(ctx context.Context,c Chain)error{
	_,err:=d.StageTracked(ctx,c)
	return err
}

// StageTracked reports successful creation separately from append failure.
// An error before confirmed creation is ambiguous; do not adopt/delete it.
func (d Driver) StageTracked(ctx context.Context,c Chain)(bool,error){
	o,err:=d.Inspect(ctx,c);if err!=nil{return false,err}
	if o.Exists||o.Attached{return false,fmt.Errorf("refuse existing chain %s; do not adopt unowned object",c.Name)}
	if _,err=d.run(ctx,c,"-N",c.Name);err!=nil{return false,err}
	for i,r:=range c.Rules{
		o,err=d.Inspect(ctx,c);if err!=nil{return true,err}
		if !o.Exists||o.Attached||o.PrefixLength!=i{return true,fmt.Errorf("detached stage drift")}
		if _,err=d.run(ctx,c,append([]string{"-A",c.Name},r...)...);err!=nil{return true,err}
	}
	o,err=d.Inspect(ctx,c);if err!=nil{return true,err}
	if !o.Complete||o.Attached{return true,fmt.Errorf("stage verification failed")}
	return true,nil
}

// AttachFirst and Detach require an exact previously staged/owned chain.
// Their callers must coordinate old/new slots and temporary guards.
func(d Driver)AttachFirst(ctx context.Context,c Chain)error{
	o,err:=d.Inspect(ctx,c);if err!=nil{return err}
	if !o.Complete{return fmt.Errorf("incomplete chain")}
	if o.Attached{
		if o.First{return nil}
		return fmt.Errorf("attached chain is not first")
	}
	if _,err=d.run(ctx,c,"-I",c.Parent,"1","-j",c.Name);err!=nil{return err}
	o,err=d.Inspect(ctx,c);if err!=nil{return err}
	if !o.Complete||!o.Attached||!o.First{return fmt.Errorf("attach verification failed")}
	return nil
}
// AttachBehindGuard only inserts a previously staged final filter chain
// immediately behind its exact first temporary guard. Inspect both against
// the same table capture. No adoption of an already attached final chain.
// The caller holds the common lock and owns both descriptors.
func(d Driver)AttachBehindGuard(ctx context.Context,c,guard Chain)error{
 if err:=c.Validate();err!=nil{return err}
 if err:=guard.Validate();err!=nil{return err}
 if c.Binary!=guard.Binary||c.Table!="filter"||guard.Table!=c.Table||c.Parent!=guard.Parent||
  !((guard.Name=="NX4TX"&&(c.Name=="NX4FA"||c.Name=="NX4FB"))||(guard.Name=="NX6TX"&&(c.Name=="NX6FA"||c.Name=="NX6FB"))){
  return fmt.Errorf("invalid guarded attachment scope")
 }
 check:=func(attached bool)error{
  raw,err:=d.run(ctx,c,"-S");if err!=nil{return err}
  g,err:=InspectTable(guard,raw);if err!=nil{return err}
  o,err:=InspectTable(c,raw);if err!=nil{return err}
  if !g.Complete||!g.Attached||!g.First||g.Position!=1||!o.Complete||o.Attached!=attached||attached&&o.Position!=2{return fmt.Errorf("guarded attachment boundary changed")}
  return nil
 }
 if err:=check(false);err!=nil{return err}
 if _,err:=d.run(ctx,c,"-I",c.Parent,"2","-j",c.Name);err!=nil{return err}
 return check(true)
}
func(d Driver)Detach(ctx context.Context,c Chain)error{
	o,err:=d.Inspect(ctx,c);if err!=nil{return err}
	if !o.Complete{return fmt.Errorf("incomplete owned chain")}
	if !o.Attached{return nil}
	if _,err=d.run(ctx,c,"-D",c.Parent,"-j",c.Name);err!=nil{return err}
	o,err=d.Inspect(ctx,c);if err!=nil{return err}
	if !o.Complete||o.Attached{return fmt.Errorf("detach verification failed")}
	return nil
}

// RemoveDetached is permitted only with a write-ahead proof that the caller
// owns this spec (possibly a partial stage). It never clears an attached or
// foreign chain and removes known rules from the end, preserving the prefix.
func(d Driver)RemoveDetached(ctx context.Context,c Chain)error{
 return d.removeDetached(ctx,c,nil)
}

// RemoveDetachedChecked preserves the same narrow deletion grammar and
// additionally requires an independent full-scope audit before every
// rule or chain deletion, including retries of a shrinking prefix.
func(d Driver)RemoveDetachedChecked(ctx context.Context,c Chain,audit func()error)error{
 if audit==nil{return fmt.Errorf("cleanup audit required")}
 return d.removeDetached(ctx,c,audit)
}
func(d Driver)removeDetached(ctx context.Context,c Chain,audit func()error)error{
	for{
  if e:=ctx.Err();e!=nil{return e}
  if audit!=nil{if e:=audit();e!=nil{return e}}
		o,err:=d.Inspect(ctx,c);if err!=nil{return err}
		if o.Attached{return fmt.Errorf("refuse attached chain removal")}
		if !o.Exists{return nil}
		if o.PrefixLength==0{
			if _,err=d.run(ctx,c,"-X",c.Name);err!=nil{return err}
			o,err=d.Inspect(ctx,c);if err!=nil{return err}
			if o.Exists{return fmt.Errorf("chain still exists")}
			return nil
		}
		r:=c.Rules[o.PrefixLength-1]
		if _,err=d.run(ctx,c,append([]string{"-D",c.Name},r...)...);err!=nil{return err}
		next,err:=d.Inspect(ctx,c);if err!=nil{return err}
		if !next.Exists||next.Attached||next.PrefixLength!=o.PrefixLength-1{return fmt.Errorf("partial cleanup drift")}
	}
}
