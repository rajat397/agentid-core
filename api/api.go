package api

import (
	"crypto/ecdsa"
	"io"
	"time"

	"github.com/rajat397/agentid-core/internal/agentid"
)

type (
	Ledger                = agentid.Ledger
	Receipt               = agentid.Receipt
	Signer                = agentid.Signer
	Signature             = agentid.Signature
	Profile               = agentid.Profile
	PolicyBundle          = agentid.PolicyBundle
	PolicyCache           = agentid.PolicyCache
	BucketStamp           = agentid.BucketStamp
	TimestampInfo         = agentid.TimestampInfo
	ToolMapping           = agentid.ToolMapping
	Delegation            = agentid.Delegation
	DelegationOptions     = agentid.DelegationOptions
	ActOptions            = agentid.ActOptions
	ValidationResult      = agentid.ValidationResult
	Mismatch              = agentid.Mismatch
	CommandHandler        = agentid.CommandHandler
	TokenIdentity         = agentid.TokenIdentity
	TokenExchangeRequest  = agentid.TokenExchangeRequest
	TokenExchangeResponse = agentid.TokenExchangeResponse
	VerifiedToken         = agentid.VerifiedToken
	OIDCVerifierOptions   = agentid.OIDCVerifierOptions
	VerifiedIDToken       = agentid.VerifiedIDToken
	SPIFFEID              = agentid.SPIFFEID
	SCIMUser              = agentid.SCIMUser
	SCIMLifecycleIntent   = agentid.SCIMLifecycleIntent
	NGACGraph             = agentid.NGACGraph
	NGACRequest           = agentid.NGACRequest
	Decision              = agentid.Decision
)

const (
	OperatorModeEnforce    = agentid.OperatorModeEnforce
	OperatorModeShadow     = agentid.OperatorModeShadow
	StatusRevoked          = agentid.StatusRevoked
	DefaultTSA             = agentid.DefaultTSA
	ZeroHash               = agentid.ZeroHash
	TokenExchangeGrantType = agentid.TokenExchangeGrantType
	TokenTypeJWT           = agentid.TokenTypeJWT
	TokenTypeAccessToken   = agentid.TokenTypeAccessToken
	SCIMUserSchema         = agentid.SCIMUserSchema
	SCIMGroupSchema        = agentid.SCIMGroupSchema
	SCIMPatchOpSchema      = agentid.SCIMPatchOpSchema
)

func BuildVersion() string { return agentid.BuildVersion }

func TimestampNow() string { return agentid.TimestampNow() }

func CanonicalJSON(value any) ([]byte, error) { return agentid.CanonicalJSON(value) }

func GenerateKeyPair() ([]byte, []byte, error) { return agentid.GenerateKeyPair() }

func ParsePrivatePEM(data []byte) (*ecdsa.PrivateKey, error) { return agentid.ParsePrivatePEM(data) }

func ParsePublicPEM(data []byte) (*ecdsa.PublicKey, error) { return agentid.ParsePublicPEM(data) }

func SignRaw(key *ecdsa.PrivateKey, data []byte) (string, error) { return agentid.SignRaw(key, data) }

func VerifyJOSESignature(key *ecdsa.PublicKey, data []byte, signature string) bool {
	return agentid.VerifyJOSESignature(key, data, signature)
}

func NewDevSigner(privatePEM, publicPEM []byte, kid string) (Signer, error) {
	return agentid.NewDevSigner(privatePEM, publicPEM, kid)
}

func ExampleProfile() Profile { return agentid.ExampleProfile() }

func ChainHead(ledger *Ledger) (string, error) { return agentid.ChainHead(ledger) }

func BuildTimestampReq(hashHex string) ([]byte, error) {
	return agentid.BuildTimestampReq(hashHex)
}

func ParseTimestampResp(der []byte) (TimestampInfo, error) {
	return agentid.ParseTimestampResp(der)
}

func VerifyAnchor(record map[string]any, ledger *Ledger) []string {
	return agentid.VerifyAnchor(record, ledger)
}

func VerifyAnchorBinding(record map[string]any) []string {
	return agentid.VerifyAnchorBinding(record)
}

func LoadAnchors(path string) ([]map[string]any, error) {
	return agentid.LoadAnchors(path)
}

func DetectAnchorGaps(anchors []map[string]any, ledger *Ledger) []string {
	return agentid.DetectAnchorGaps(anchors, ledger)
}

func BuildMockTimestampResponse(headHash, genTime string, serial int64) ([]byte, error) {
	return agentid.BuildMockTimestampResponse(headHash, genTime, serial)
}

func LoadBucketStamp(path string) (BucketStamp, error) {
	return agentid.LoadBucketStamp(path)
}

func VerifyBucketStamp(stamp BucketStamp, publicKeys map[string]string, expectedHead string) []string {
	return agentid.VerifyBucketStamp(stamp, publicKeys, expectedHead)
}

func BucketStampFromMap(raw map[string]any) BucketStamp {
	return agentid.BucketStampFromMap(raw)
}

func PolicyBundleBody(bundle PolicyBundle) map[string]any {
	return agentid.PolicyBundleBody(bundle)
}

func NewPolicyCache(keys map[string]string, maxAge time.Duration) *agentid.PolicyCache {
	return agentid.NewPolicyCache(keys, maxAge)
}

func ProfileFromMap(value map[string]any) (Profile, error) {
	return agentid.ProfileFromMap(value)
}

func BuildStatusToken(uri string, statuses []int, signer Signer, iat, exp, ttl int, version uint64) (string, error) {
	return agentid.BuildStatusToken(uri, statuses, signer, iat, exp, ttl, version)
}

func VerifySignature(alg, publicMaterial string, payload any, value string) bool {
	return agentid.VerifySignature(alg, publicMaterial, payload, value)
}

func DecodeJSON(data []byte) (any, error) { return agentid.DecodeJSON(data) }

func AsMap(value any) map[string]any { return agentid.AsMap(value) }

func ReceiptFromMap(raw map[string]any) Receipt { return agentid.ReceiptFromMap(raw) }

func VerifyStatusTokenAtIssuedTime(token string, publicKeys map[string]string, maxStatusAge int) (map[string]any, error) {
	return agentid.VerifyStatusTokenAtIssuedTime(token, publicKeys, maxStatusAge)
}

func CheckStatusAtIssuedTime(token string, idx int, publicKeys map[string]string, maxStatusAge int) (int, error) {
	return agentid.CheckStatusAtIssuedTime(token, idx, publicKeys, maxStatusAge)
}

func AsSlice(value any) []any { return agentid.AsSlice(value) }

func StringValue(value any) string { return agentid.StringValue(value) }

func IntValue(value any) int { return agentid.IntValue(value) }

func FormatTimestamp(at time.Time) string { return agentid.FormatTimestamp(at) }

func PseudonymousID(raw string) string { return agentid.PseudonymousID(raw) }

func RunCLI(args []string, stdout, stderr io.Writer) int { return agentid.Run(args, stdout, stderr) }

func RegisterEnterpriseCommand(name string, handler CommandHandler) error {
	return agentid.RegisterEnterpriseCommand(name, handler)
}

func DigestSHA256(data []byte) string { return agentid.DigestSHA256(data) }

func ReconcileEvidenceSpans(spans []map[string]any, ledger *Ledger) []Mismatch {
	return agentid.ReconcileEvidenceSpans(spans, ledger)
}

func VerifyArchive(path string, receipt *Receipt) []string {
	return agentid.VerifyArchive(path, receipt)
}

func IsTombstoned(ledger *Ledger, subjectRef string) bool {
	return agentid.IsTombstoned(ledger, subjectRef)
}

func CreateDelegation(privatePEM []byte, subject map[string]any, actorID string,
	constraints map[string]any, expiresAt string, opts DelegationOptions) (Delegation, error) {
	return agentid.CreateDelegation(privatePEM, subject, actorID, constraints, expiresAt, opts)
}

func Act(ledger *Ledger, chain []Delegation, action map[string]any, profile Profile,
	publicPEM []byte, opts ActOptions) (*Receipt, ValidationResult, error) {
	return agentid.Act(ledger, chain, action, profile, publicPEM, opts)
}

func VerifyTokenExchange(request TokenExchangeRequest, keys map[string]*ecdsa.PublicKey, expectedAudience string, now time.Time) (VerifiedToken, error) {
	return agentid.VerifyTokenExchange(request, keys, expectedAudience, now)
}

func VerifyJWT(token string, keys map[string]*ecdsa.PublicKey, expectedAudience string, now time.Time) (VerifiedToken, error) {
	return agentid.VerifyJWT(token, keys, expectedAudience, now)
}

func VerifyIDToken(token string, keys map[string]*ecdsa.PublicKey, options OIDCVerifierOptions, now time.Time) (VerifiedIDToken, error) {
	return agentid.VerifyIDToken(token, keys, options, now)
}

func ParseSPIFFEID(raw string) (SPIFFEID, error) { return agentid.ParseSPIFFEID(raw) }

func VerifySPIFFEID(raw string, allowedTrustDomains []string) (SPIFFEID, error) {
	return agentid.VerifySPIFFEID(raw, allowedTrustDomains)
}

func VerifySPIFFEIDBinding(actorID, attestationID string, allowedTrustDomains []string) (SPIFFEID, error) {
	return agentid.VerifySPIFFEIDBinding(actorID, attestationID, allowedTrustDomains)
}

func VerifySCIMUserResource(raw map[string]any) (SCIMUser, error) {
	return agentid.VerifySCIMUserResource(raw)
}

func VerifySCIMUserDeactivation(raw map[string]any) (SCIMLifecycleIntent, error) {
	return agentid.VerifySCIMUserDeactivation(raw)
}

func VerifySCIMDeactivationPatch(raw map[string]any, resourceID string) (SCIMLifecycleIntent, error) {
	return agentid.VerifySCIMDeactivationPatch(raw, resourceID)
}

func VerifyNGACPolicyGraph(raw map[string]any) (NGACGraph, error) {
	return agentid.VerifyNGACPolicyGraph(raw)
}

func EvaluateNGACRequest(graph NGACGraph, request NGACRequest) (Decision, error) {
	return agentid.EvaluateNGACRequest(graph, request)
}
