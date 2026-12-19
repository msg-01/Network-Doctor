// Package model holds the platform-neutral data that every layer shares.
// Collectors (per operating system) produce these types; the core rules only read them.
package model

import (
	"errors"
	"time"
)

// ErrNeedsFullAccess is returned when a read needs administrator rights the program does not have right now.
// The web page shows a "needs full access" card with the Unlock button instead of a false empty list.
var ErrNeedsFullAccess = errors.New("this needs full access: press 'Unlock full access'")

const (
	SevFail = "FAIL"
	SevWarn = "WARN"
	SevInfo = "INFO"
	SevOK   = "OK"
)

// Finding is one result of the diagnosis.
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Priority int    `json:"priority"` // lower = more likely the root cause
	FixID    string `json:"fixId,omitempty"`
	FixArg   string `json:"fixArg,omitempty"`
	FixText  string `json:"fixText,omitempty"`
}

type RootCause struct {
	Level   string   `json:"level"`
	Text    string   `json:"text"`
	Finding *Finding `json:"finding,omitempty"`
}

// Network is one active network connection of this machine.
type Network struct {
	Name       string `json:"name"`
	IPv4       string `json:"ipv4"`
	Prefix     int    `json:"prefix"`
	Gateway    string `json:"gateway"`
	Category   string `json:"category"` // Public | Private | Domain | "" when the OS has no such concept
	Profile    string `json:"profile"`  // network name as the OS knows it
	Virtual    bool   `json:"virtual"`
	Primary    bool   `json:"primary"`              // a real LAN/Wi-Fi connection with a gateway
	SMBAllowed *bool  `json:"smbAllowed,omitempty"` // does the OS firewall let file sharing in on this network? nil = unknown
}

// PhoneCard is what a person types into a phone's "add network storage" form. Samsung "My Files" asks for:
// the type (SMB v2/v3), the address (IP), the port, a user name and password (or anonymous) and a display name.
type PhoneCard struct {
	Type        string         `json:"type"`
	Port        int            `json:"port"`
	Addresses   []PhoneAddress `json:"addresses"`
	DisplayName string         `json:"displayName"`
	Accounts    []string       `json:"accounts"`
	GuestOn     bool           `json:"guestOn"`
	Shares      []string       `json:"shares"`    // the folders the phone lists after it has connected
	Warnings    []string       `json:"warnings"`  // plain-language problems that would stop the phone
	Notes       []string       `json:"notes"`     // good-to-know tips that do not block the phone
	Checklist   []CheckItem    `json:"checklist"` // what to check on the phone itself
}

type PhoneAddress struct {
	IP       string `json:"ip"`
	Network  string `json:"network"` // the Wi-Fi / network name
	Category string `json:"category"`
	Best     bool   `json:"best"`
}

type Share struct {
	Name             string   `json:"name"`
	Path             string   `json:"path"`
	Exists           bool     `json:"exists"`
	Perms            []string `json:"perms"` // human-readable permission lines
	WholeDrive       bool     `json:"wholeDrive"`
	ProfilesRoot     bool     `json:"profilesRoot"`
	OpenToEveryone   bool     `json:"openToEveryone"`
	EveryoneCanWrite bool     `json:"everyoneCanWrite"`
	GuestAccess      bool     `json:"guestAccess"`
	Risks            []string `json:"risks"`
	// Reach says who can open it: "everyone" (no password may be needed), "accounts" (any account on this computer),
	// "listed" (only accounts named in the permissions), "unknown" or "" (not worked out on this system).
	Reach string `json:"reach,omitempty"`
}

type Session struct {
	ID           string `json:"id"`
	Client       string `json:"client"`
	User         string `json:"user"`
	Device       string `json:"device"`
	MAC          string `json:"mac"`
	Kind         string `json:"kind"` // e.g. "Phone/tablet-like (private MAC)", "GUEST - no password"
	Protocol     string `json:"protocol"`
	Opens        int    `json:"opens"`
	IdleSec      int64  `json:"idleSec"`
	ConnectedSec int64  `json:"connectedSec"`
	Signed       string `json:"signed"`
	Encrypted    string `json:"encrypted"`
}

type OpenFile struct {
	ID        string `json:"id"`
	SessionID string `json:"sessionId"`
	User      string `json:"user"`
	Client    string `json:"client"`
	Path      string `json:"path"`
}

type LogonEvent struct {
	Time   time.Time `json:"time"`
	Result string    `json:"result"` // Success | FAILED
	User   string    `json:"user"`
	From   string    `json:"from"`
	Device string    `json:"device"`
	Auth   string    `json:"auth"`
	Reason string    `json:"reason"`
}

type BlockEvent struct {
	Time   time.Time `json:"time"`
	Source string    `json:"source"`
}

// DenyRule is a rule of a third-party firewall that refuses incoming file sharing.
type DenyRule struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
}

type NetChange struct {
	Kind string `json:"kind"` // IpChanged | ProfileRenamed
	Text string `json:"text"`
}

// Facts is everything the collectors learned about this machine, in neutral form.
type Facts struct {
	OS                string       `json:"os"`
	Hostname          string       `json:"hostname"`
	Privileged        bool         `json:"privileged"`
	ClientIP          string       `json:"clientIp"`
	Networks          []Network    `json:"networks"`
	ServiceRunning    *bool        `json:"serviceRunning,omitempty"`
	ServiceName       string       `json:"serviceName"`
	Listening         *bool        `json:"listening,omitempty"`
	Shares            []Share      `json:"shares"`
	SharesKnown       bool         `json:"sharesKnown"`
	SecuritySoftware  []string     `json:"securitySoftware"`
	ThirdPartyDeny    []DenyRule   `json:"thirdPartyDeny"`
	BlockLogging      *bool        `json:"blockLogging,omitempty"` // can this OS tell us about blocked connections? nil = n/a
	Blocked           []BlockEvent `json:"blocked"`
	Logons            []LogonEvent `json:"logons"`
	GuestEnabled      bool         `json:"guestEnabled"`
	Accounts          []string     `json:"accounts"`                    // enabled accounts a phone can sign in with (never the Guest account)
	CurrentAccount    string       `json:"currentAccount,omitempty"`    // the account of the person using this computer
	MicrosoftAccounts []string     `json:"microsoftAccounts,omitempty"` // accounts that sign in with a Microsoft account (phone needs its password, not the PIN)
	NetChanges        []NetChange  `json:"netChanges"`
	PlatformFindings  []Finding    `json:"platformFindings"` // OS-specific checks done by the collector
	Errors            []string     `json:"errors"`
}

type ShareAccess struct {
	Share      string `json:"share"`
	Path       string `json:"path"`
	SharePerm  string `json:"sharePerm"`
	FolderPerm string `json:"folderPerm"`
	Effective  string `json:"effective"`
}

type FixPlan struct {
	Title    string   `json:"title"`
	Commands []string `json:"commands"`
	Warning  string   `json:"warning"`
}

// ---- guided phone test ----

type TraceSource struct {
	IP       string    `json:"ip"`
	Attempts int       `json:"attempts"` // connection requests that reached this machine
	Answered int       `json:"answered"` // ...that this machine accepted
	Blocked  int       `json:"blocked"`  // ...that were refused/dropped (when the OS can say)
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
}

type TraceResult struct {
	Method  string        `json:"method"`
	Running bool          `json:"running"`
	Started time.Time     `json:"started"`
	Sources []TraceSource `json:"sources"`
	Note    string        `json:"note"`
}

type Verdict struct {
	Level string `json:"level"` // OK | WARN | FAIL | INFO
	Title string `json:"title"`
	Text  string `json:"text"`
	Next  string `json:"next"`
	// Kind says what happened without relying on the wording: silent | blocked | accepted | mixed | unanswered | "" (not a test result)
	Kind string `json:"kind,omitempty"`
}

// CheckItem is one line of the "check on the phone" list. Relevant means the facts point at it.
type CheckItem struct {
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Relevant bool   `json:"relevant"`
}

func Bool(v bool) *bool { return &v }
