package control
import("fmt";"regexp")
var bootIDPattern=regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var digestPattern=regexp.MustCompile(`^[0-9a-f]{64}$`)
// RecoveryIdentity binds a journal to the verified committed state and boot.
// It is collected under the transaction lock, not supplied by the CLI.
type RecoveryIdentity struct{
 BootID string `json:"boot_id"`
 BeforeAbsent bool `json:"before_absent"`
 BeforeDigest string `json:"before_digest,omitempty"`
 AfterDigest string `json:"after_digest"`
}
func(i RecoveryIdentity)Validate()error{
 if !bootIDPattern.MatchString(i.BootID)||!digestPattern.MatchString(i.AfterDigest)||
 (i.BeforeAbsent&&i.BeforeDigest!="")||(!i.BeforeAbsent&&!digestPattern.MatchString(i.BeforeDigest)){return fmt.Errorf("invalid journal recovery identity")}
 return nil
}
