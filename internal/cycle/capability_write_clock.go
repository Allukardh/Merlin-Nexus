package cycle

import "fmt"

// A caller-supplied clock is sampled across a single locked operation,
// not just once at entry. No native producer is wired yet. Reject backward
// movement, invalid time, stale/future evidence and overlong audits.
// Seconds are deliberately consistent with the persisted journal schema.
type capabilityWriteClock struct{
	now func()int64
	maxAge,last,observed int64
}
func(c *capabilityWriteClock)sample()(int64,error){
	if c==nil||c.now==nil||c.maxAge<=0{return 0,fmt.Errorf("explicit write clock and freshness required")}
	n:=c.now()
	if n<=0||n<c.last{return 0,fmt.Errorf("write clock invalid or moved backward")}
	c.last=n
	return n,nil
}
func(c *capabilityWriteClock)recheck()error{
	n,err:=c.sample()
	if err!=nil{return err}
	if c.observed<=0||c.observed>n||n-c.observed>c.maxAge{return fmt.Errorf("write evidence expired")}
	return nil
}
