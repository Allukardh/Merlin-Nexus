package control

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestJournalLegacyWriterPreservesUnknownEvidence(t *testing.T) {
	for _,tc:=range []struct{name,raw string}{
		{"future_schema",`{"schema":2,"phase":"capability_guard","updated_unix":100}`},
		{"corrupt",`{"schema":1,`},
		{"unknown_field",`{"schema":1,"future_payload":{}}`},
	} {
		t.Run(tc.name,func(t *testing.T){
			c,_,tr:=setup(t)
			if err:=os.WriteFile(c.Journal.Path,[]byte(tc.raw),0600);err!=nil { t.Fatal(err) }
			r:=Record{Schema:Schema,Phase:"begin",Transition:tr}
			if err:=c.Journal.Save(r);!errors.Is(err,ErrRecoveryRequired) { t.Fatalf("save: %v",err) }
			if err:=c.Journal.clear();!errors.Is(err,ErrRecoveryRequired) { t.Fatalf("clear: %v",err) }
			got,err:=os.ReadFile(c.Journal.Path)
			if err!=nil||!bytes.Equal(got,[]byte(tc.raw)) { t.Fatalf("evidence changed %q / %v",got,err) }
		})
	}
}

func TestJournalLegacyWriterRefusesExplicitNewSchema(t *testing.T) {
	c,_,tr:=setup(t)
	r:=Record{Schema:2,Phase:"begin",Transition:tr}
	if err:=c.Journal.Save(r);err==nil { t.Fatal("unsupported schema reinterpreted") }
	if _,err:=os.Stat(c.Journal.Path);!errors.Is(err,os.ErrNotExist) { t.Fatal("unexpected journal",err) }
	r.Schema=0
	if err:=c.Journal.Save(r);err!=nil { t.Fatal(err) }
	r.Schema=Schema
	r.Phase="prepare"
	if err:=c.Journal.Save(r);err!=nil { t.Fatal(err) }
	got,err:=c.Journal.Load()
	if err!=nil||got==nil||got.Phase!="prepare"||got.Schema!=Schema { t.Fatalf("%+v / %v",got,err) }
	if err=c.Journal.clear();err!=nil { t.Fatal(err) }
	got,err=c.Journal.Load()
	if err!=nil||got!=nil { t.Fatalf("cleanup %+v / %v",got,err) }
}
