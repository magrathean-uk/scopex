package grant

// Activity is one kind of test that a grant can allow.
type Activity string

const (
	Recon             Activity = "recon"
	VulnScan          Activity = "vuln-scan"
	Exploit           Activity = "exploit"
	SocialEngineering Activity = "social-engineering"
	Physical          Activity = "physical"
	DoS               Activity = "dos"
	CredentialAttacks Activity = "credential-attacks"
	PostExploitation  Activity = "post-exploitation"
)

// activities is the only list of activities. docs/WIRE.md holds the full
// definitions with examples and boundaries.
var activities = []struct {
	name    Activity
	meaning string
}{
	{Recon, "find and identify hosts, services and public information, without testing for weaknesses"},
	{VulnScan, "check for weaknesses with probes that show one is likely, without using it"},
	{Exploit, "use a weakness to gain access, read data or run code, as far as needed to prove it"},
	{SocialEngineering, "deceive or persuade people, for example by phishing or pretext calls"},
	{Physical, "enter premises or touch equipment"},
	{DoS, "deliberately overload or interrupt a service"},
	{CredentialAttacks, "guess, crack, capture or try passwords, keys, tokens or other credentials"},
	{PostExploitation, "act from access already gained, for example raise privileges or move to other systems"},
}

// Activities returns every activity in the documented order.
func Activities() []Activity {
	list := make([]Activity, len(activities))
	for i, activity := range activities {
		list[i] = activity.name
	}
	return list
}

// Known reports whether a grant can list the activity.
func (a Activity) Known() bool { return a.Meaning() != "" }

// Meaning describes the activity in one line, or is empty for an unknown one.
func (a Activity) Meaning() string {
	for _, activity := range activities {
		if activity.name == a {
			return activity.meaning
		}
	}
	return ""
}
