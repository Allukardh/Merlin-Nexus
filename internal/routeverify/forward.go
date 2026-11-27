package routeverify
import("context";"fmt";"net/netip";"github.com/Allukardh/Merlin-Nexus/internal/systemio")
// VerifyMarkedIPv6 simulates the previously installed mark for every
// observed global address of a MAC, independent of current IPv4 policy.
func VerifyMarkedIPv6(ctx context.Context,r systemio.Runner,lan,mac,target,egress,dest string,mark int)error{
 z,e:=netip.ParseAddr(target);m,e2:=normalizedMAC(mac)
 if r==nil||!iface.MatchString(lan)||!iface.MatchString(egress)||e!=nil||e2!=nil||!global6.Contains(z)||mark<=0{return fmt.Errorf("invalid IPv6 verification scope")}
 raw,e:=r.Run(ctx,"ip","-6","neigh","show","dev",lan);if e!=nil{return e}
 ns,e:=Neighbors(raw,lan);if e!=nil{return e}
 count:=0
 for _,n:=range ns{if n.MAC!=m{continue};count++;v:=check(ctx,r,"-6",lan,n.Address,z.String(),egress,dest,mark);if !v.Verified{return fmt.Errorf("prior marked IPv6 route: %s",v.Issue)}}
 if count==0{return fmt.Errorf("no usable IPv6 neighbor")}
 return ctx.Err()
}
