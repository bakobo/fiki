package fiki

// fiki-go runs the KERI profile's vector set, vectors/keri/ (`this.i` @8vwrexxc, @9z57sejw).
//
// A separate contract from the shared vectors/: its own format number, refusals named by the
// profile's neutral section 9 codes rather than fiki's kind names, and a resolver a KERI verifier
// would back with key event logs, built here from the keys table each file carries. The resolver
// and the policy-applying verifier are restated from the rules the files themselves state (policy,
// case_policy), and the files are read from the repository root, never copied.
//
// The resolver is authoritative (@6g9zjsv9) and knows key state alone (@7w7nv94j). It looks every
// keyid up in the table, answers (nil, nil) for a keyid it holds no key state for, and returns
// UnsupportedSigner for a key state with no single effective signer. It knows nothing of B keyids:
// since keri_vectors_format 8 the library takes their key from the prefix and never asks
// (@37rktct3), and the case whose B keyid the table does not list would fail if it did. It never
// decodes a D keyid as a key, which is exactly what one of the vectors is there to catch, and it
// carries no well-formedness check: a keyid that is not an AID, or a weak B key, is fiki's to refuse, so the
// refusal vectors for them test the library rather than this file. The keys table itself is
// checked against keys_rule with the library's wellFormedAID.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var keriDir = filepath.Join("..", "vectors", "keri")

var keriFiles = []string{"rfc9421.json", "requests.json", "responses.json", "refusals.json", "legacy.json"}

// The kinds to the profile's section 9 codes, as vectors/keri/generate.py's CODES table maps
// fiki-py's classes. MissingKey has no code of its own: keyid is REQUIRED in the profile, so its
// absence is a malformed Signature-Input.
var profileCodes = map[string]string{
	KindMissingSignature:        "missing-signature",
	KindMissingSignatureInput:   "missing-signature-input",
	KindMalformedSignature:      "malformed-signature",
	KindMalformedSignatureInput: "malformed-signature-input",
	KindMissingKey:              "malformed-signature-input",
	KindMalformedSignatureLabel: "malformed-signature-label",
	KindMissingSignatureLabel:   "missing-signature-label",
	KindMalformedSignatureValue: "malformed-signature-value",
	KindDuplicateComponent:      "duplicate-component",
	KindUnsupportedComponent:    "unsupported-component",
	KindInsufficientCoverage:    "insufficient-coverage",
	KindMalformedKey:            "malformed-key",
	KindUnknownKey:              "unknown-key",
	KindUnsupportedSigner:       "unsupported-signer",
	KindUnsupportedAlgorithm:    "unsupported-algorithm",
	KindMissingComponent:        "missing-component",
	KindSignatureMismatch:       "signature-mismatch",
	KindSignatureTooOld:         "signature-stale",
	KindSignatureExpired:        "signature-expired",
	KindMalformedDigest:         "malformed-digest",
	KindDigestMismatch:          "digest-mismatch",
	KindUncoveredBody:           "uncovered-body",
	KindUnauthenticated:         "unauthenticated",
}

type keriMessage struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    *string           `json:"body"`
}

func (m *keriMessage) body() []byte {
	if m.Body == nil {
		return nil
	}
	return []byte(*m.Body)
}

func (m *keriMessage) asRequest() *Request {
	return &Request{Method: m.Method, URL: m.URL, Headers: m.Headers, Body: m.body()}
}

type keriKey struct {
	Keyid        string  `json:"keyid"`
	Kind         string  `json:"kind"`
	EffectiveKey *string `json:"effective_key"`
	SeedHex      string  `json:"seed_hex"`
	WeakKey      bool    `json:"weak_key"`
	KeyState     *struct {
		Keys []string `json:"keys"`
	} `json:"key_state"`
}

type keriPolicy struct {
	MaxAge          int64    `json:"max_age"`
	Skew            int64    `json:"skew"`
	RequestMinimum  []string `json:"request_minimum"`
	ResponseMinimum []string `json:"response_minimum"`
	ExpectedKeyid   string   `json:"expected_keyid"`
	Authorities     []string `json:"authorities"`
}

type keriCase struct {
	ID             string          `json:"id"`
	Kind           string          `json:"kind"`
	Request        keriMessage     `json:"request"`
	Response       *keriMessage    `json:"response"`
	Policy         json.RawMessage `json:"policy"`
	Now            float64         `json:"now"`
	Error          string          `json:"error"`
	VerifiedByFiki *bool           `json:"verified_by_fiki"`
	Why            string          `json:"why"`
	Covered        []string        `json:"covered"`
	Keyid          string          `json:"keyid"`
	SeedHex        string          `json:"seed_hex"`
	Created        int64           `json:"created"`
	Expected       struct {
		Keyid     string   `json:"keyid"`
		Covered   []string `json:"covered"`
		Base      string   `json:"base"`
		Signature string   `json:"signature"`
	} `json:"expected"`
}

type keriFile struct {
	KeriVectorsFormat *int            `json:"keri_vectors_format"`
	VectorsFormat     *int            `json:"vectors_format"`
	Profile           json.RawMessage `json:"profile"`
	Policy            json.RawMessage `json:"policy"`
	KeysRule          string          `json:"keys_rule"`
	Keys              []keriKey       `json:"keys"`
	Codes             []string        `json:"codes"`
	VerifyOnly        []string        `json:"verify_only"`
	Cases             []keriCase      `json:"cases"`
}

// keriCounts pins how many cases each KERI vector file holds, read from the files once at
// hardening-a (tick 7xbw, T8); see pinned.
var keriCounts = map[string]int{
	"keri/rfc9421.json":   1,
	"keri/requests.json":  25,
	"keri/responses.json": 4,
	"keri/refusals.json":  95,
	"keri/legacy.json":    12,
}

func loadKeri(t *testing.T, name string) keriFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(keriDir, name))
	if err != nil {
		t.Fatalf("the KERI vectors are not where every port reaches them: %v", err)
	}
	var file keriFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return file
}

// policyFor is the file's policy extended by the case's, as the file's case_policy rule states.
func policyFor(t *testing.T, file keriFile, c keriCase) keriPolicy {
	t.Helper()
	var policy keriPolicy
	if err := json.Unmarshal(file.Policy, &policy); err != nil {
		t.Fatal(err)
	}
	if len(c.Policy) > 0 {
		if err := json.Unmarshal(c.Policy, &policy); err != nil {
			t.Fatal(err)
		}
	}
	return policy
}

func b64urlLoose(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(text, "="))
	if err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	return raw
}

// keriResolver is what a KERI verifier's key lookup does, for a keys table.
func keriResolver(keys []keriKey) Resolver {
	table := map[string]keriKey{}
	for _, entry := range keys {
		if entry.Kind == "transferable" {
			table[entry.Keyid] = entry
		}
	}
	return func(keyid string) ([]byte, error) {
		entry, ok := table[keyid]
		if !ok {
			return nil, nil
		}
		if entry.EffectiveKey == nil {
			return nil, &Error{
				Kind:    KindUnsupportedSigner,
				Message: "The key state of " + keyid + " has no single key that satisfies its threshold.",
				Keyid:   keyid,
			}
		}
		return base64.RawURLEncoding.DecodeString(*entry.EffectiveKey)
	}
}

// keyFor is the key a signature is checked with when a base is rebuilt: a B prefix's own, else the
// table's.
func keyFor(t *testing.T, keyid string, keys []keriKey) []byte {
	t.Helper()
	if strings.HasPrefix(keyid, "B") {
		return b64urlLoose(t, "A"+keyid[1:])[1:]
	}
	key, err := keriResolver(keys)(keyid)
	if err != nil || key == nil {
		t.Fatalf("no key resolves for %s: %v", keyid, err)
	}
	return key
}

// keriVerify verifies a case's message as a KERI verifier would, under the given policy. fiki's
// clock is whole seconds, and the profile rounds a fractional one down (section 6), so a case's
// fractional now is floored here.
func keriVerify(request keriMessage, response *keriMessage, now float64, policy keriPolicy, keys []keriKey) (*Verdict, error) {
	opts := VerifyOptions{
		MaxAge:  &policy.MaxAge,
		Skew:    &policy.Skew,
		Now:     int64(math.Floor(now)),
		Resolve: keriResolver(keys),
	}
	if policy.ExpectedKeyid != "" {
		opts.ExpectedKeyid = String(policy.ExpectedKeyid)
	}
	if response != nil {
		opts.Body = response.body()
		opts.Minimum = policy.ResponseMinimum
		opts.NoMinimum = policy.ResponseMinimum == nil
		// Where a case's policy names no expected keyid, the decline is stated aloud, as format 3
		// part two requires (@524c8qgv).
		opts.AnyKeyid = policy.ExpectedKeyid == ""
		return VerifyResponse(response.Status, request.asRequest(), response.Headers, opts)
	}
	opts.Body = request.body()
	opts.Minimum = policy.RequestMinimum
	// The KERI profile's policy names authorities only where a case does; elsewhere it declines
	// the check, which format 3 requires saying aloud (@524c8qgv).
	opts.Authorities = policy.Authorities
	opts.AnyAuthority = policy.Authorities == nil
	return VerifyRequest(request.Method, request.URL, request.Headers, opts)
}

// expectedBase rebuilds the base through the signing-side builders from the parameters the
// message's Signature-Input carries, and checks the message's signature over it under the
// resolved key, so the base an accept case publishes is the one that was signed.
func expectedBase(t *testing.T, request keriMessage, response *keriMessage, keys []keriKey) (string, string) {
	t.Helper()
	message := &request
	if response != nil {
		message = response
	}
	order, members, err := parseDictionary(message.Headers["Signature-Input"])
	if err != nil || len(order) != 1 {
		t.Fatalf("Signature-Input does not hold one member: %v", err)
	}
	list := members[order[0]].List
	covered := make([]string, len(list.Items))
	for i, item := range list.Items {
		covered[i] = componentID{Name: item.Value.(string), Params: item.Params}.serialize()
	}
	var params SignatureParams
	for _, p := range list.Params {
		switch p.Key {
		case "created":
			params.Created = p.Value.(int64)
		case "expires":
			params.Expires = p.Value.(int64)
		case "nonce":
			params.Nonce = p.Value.(string)
		case "alg":
			params.Alg = p.Value.(string)
		case "keyid":
			params.Keyid = p.Value.(string)
		case "tag":
			params.Tag = p.Value.(string)
		}
	}
	var base []byte
	if response != nil {
		base, err = ResponseSignatureBase(response.Status, request.asRequest(), response.Headers, covered, params)
	} else {
		base, err = SignatureBase(request.Method, request.URL, request.Headers, covered, params)
	}
	if err != nil {
		t.Fatal(err)
	}
	signature := strings.Trim(strings.SplitN(message.Headers["Signature"], "=", 2)[1], ":")
	raw, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(keyFor(t, params.Keyid, keys), base, raw) {
		t.Fatal("the message's signature does not verify over the rebuilt base")
	}
	return string(base), signature
}

func serialized(t *testing.T, covered []string) []string {
	t.Helper()
	out := make([]string, len(covered))
	for i, spec := range covered {
		id, err := parseComponent(spec)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = id.serialize()
	}
	return out
}

func codeOf(t *testing.T, err error) string {
	t.Helper()
	var fikiErr *Error
	if !errors.As(err, &fikiErr) {
		t.Fatalf("expected a fiki.Error, got %T: %v", err, err)
	}
	code, ok := profileCodes[fikiErr.Kind]
	if !ok {
		t.Fatalf("the kind %s has no profile code", fikiErr.Kind)
	}
	return code
}

// --- the files themselves ---

func TestThisPortSatisfiesTheKeriVectorsFormatItIsRunning(t *testing.T) {
	// The same guard @4fhrre0m gives the shared set, against its own number.
	for _, name := range keriFiles {
		t.Run(name, func(t *testing.T) {
			file := loadKeri(t, name)
			if file.KeriVectorsFormat == nil || *file.KeriVectorsFormat != KeriVectorsFormat {
				t.Errorf("%s declares keri_vectors_format %v; this port satisfies %d", name, file.KeriVectorsFormat, KeriVectorsFormat)
			}
			if file.VectorsFormat != nil {
				t.Errorf("%s declares a vectors_format, which belongs to the shared set", name)
			}
			if len(file.Cases) == 0 {
				t.Errorf("%s carries no cases", name)
			}
		})
	}
}

func TestEachKeriFileNamesThePublishedProfileItPins(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "docs", "keri-profile.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range keriFiles {
		t.Run(name, func(t *testing.T) {
			var profile struct {
				Title   string `json:"title"`
				Version string `json:"version"`
				Date    string `json:"date"`
				Where   string `json:"where"`
			}
			if err := json.Unmarshal(loadKeri(t, name).Profile, &profile); err != nil {
				t.Fatal(err)
			}
			if profile.Version != "1.2.1" || profile.Where != "https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md" {
				t.Errorf("profile = %+v", profile)
			}
			if !strings.HasPrefix(string(doc), "# "+profile.Title+"\n\nVersion 1.2.1, "+profile.Date+".") {
				t.Errorf("docs/keri-profile.md is not version 1.2 of %q", profile.Title)
			}
		})
	}
}

func TestEachKeriFileStatesThePolicyItAssumes(t *testing.T) {
	for _, name := range []string{"requests.json", "responses.json", "refusals.json"} {
		t.Run(name, func(t *testing.T) {
			policy := policyFor(t, loadKeri(t, name), keriCase{})
			if policy.MaxAge != 300 || policy.Skew != 60 {
				t.Errorf("max_age %d, skew %d", policy.MaxAge, policy.Skew)
			}
			if !slices.Equal(policy.RequestMinimum, []string{`"@method"`, `"@path"`, `"@query"`}) {
				t.Errorf("request_minimum = %v", policy.RequestMinimum)
			}
			if !slices.Equal(policy.ResponseMinimum, []string{`"@status"`, `"@method";req`, `"@path";req`, `"@query";req`}) {
				t.Errorf("response_minimum = %v", policy.ResponseMinimum)
			}
			// The port's own constants are the profile's minimum sets.
			if !slices.Equal(serialized(t, RequestMinimum), policy.RequestMinimum) {
				t.Errorf("RequestMinimum = %v", RequestMinimum)
			}
			if !slices.Equal(serialized(t, ResponseMinimum), policy.ResponseMinimum) {
				t.Errorf("ResponseMinimum = %v", ResponseMinimum)
			}
		})
	}
}

func TestTheKeysTableAgreesWithItsSeedsAndKeyStates(t *testing.T) {
	// A table entry that disagrees with its own seed would make every case using it a lie.
	for _, name := range []string{"requests.json", "responses.json", "refusals.json"} {
		t.Run(name, func(t *testing.T) {
			file := loadKeri(t, name)
			if file.KeysRule == "" {
				t.Error("no keys_rule")
			}
			for _, entry := range file.Keys {
				if !wellFormedAID(entry.Keyid) {
					t.Errorf("%s is not well formed", entry.Keyid)
				}
				key, err := FromSeed(mustHex(t, entry.SeedHex))
				if err != nil {
					t.Fatal(err)
				}
				signer := key.private.Public().(ed25519.PublicKey)
				if entry.Kind == "non-transferable" {
					if entry.Keyid != key.AID() {
						t.Errorf("%s is not the AID of its seed", entry.Keyid)
					}
					continue
				}
				var state [][]byte
				for _, verfer := range entry.KeyState.Keys {
					if !strings.HasPrefix(verfer, "D") || len(verfer) != 44 {
						t.Errorf("%s is not a D verfer", verfer)
					}
					state = append(state, b64urlLoose(t, "A"+verfer[1:])[1:])
				}
				if entry.WeakKey {
					// A key no seed yields, there to be refused as it is resolved (profile R1): it is
					// the key state's one key, and the library's subgroup check refuses it.
					if len(state) != 1 || entry.EffectiveKey == nil || !bytes.Equal(b64urlLoose(t, *entry.EffectiveKey), state[0]) {
						t.Errorf("%s: a weak key is the key state's single key", entry.Keyid)
					}
					if subgroupDefect(state[0], "the weak key", entry.Keyid) == nil {
						t.Errorf("%s: the weak key lies in the prime-order subgroup", entry.Keyid)
					}
					continue
				}
				if entry.EffectiveKey == nil {
					if !bytes.Equal(signer, state[0]) {
						t.Errorf("%s: the vectors' messages are signed by the first key", entry.Keyid)
					}
					continue
				}
				if !bytes.Equal(b64urlLoose(t, *entry.EffectiveKey), signer) {
					t.Errorf("%s: the effective key is not the seed's", entry.Keyid)
				}
				if !slices.ContainsFunc(state, func(k []byte) bool { return bytes.Equal(k, signer) }) {
					t.Errorf("%s: the effective key is not in the key state", entry.Keyid)
				}
			}
		})
	}
}

func TestTheWellFormednessRuleRefusesNearMisses(t *testing.T) {
	for _, keyid := range []string{"E" + strings.Repeat("!", 43), "A" + strings.Repeat("A", 43), "not-an-aid"} {
		if wellFormedAID(keyid) {
			t.Errorf("%q should not be well formed", keyid)
		}
	}
	// bakobo/fiki#4: a keyid spelled with a non-zero pad bit would alias the same key.
	for _, entry := range loadKeri(t, "requests.json").Keys {
		if !wellFormedAID(entry.Keyid) || wellFormedAID(paddingBitAlias(entry.Keyid)) {
			t.Errorf("%s: the canonical spelling alone is well formed", entry.Keyid)
		}
	}
}

func TestEveryRefusalNamesAProfileCodeAndEveryProfileCodeIsExercised(t *testing.T) {
	file := loadKeri(t, "refusals.json")
	named := map[string]bool{}
	for _, c := range file.Cases {
		named[c.Error] = true
		// Neutral codes, never this port's kind names.
		if c.Error != strings.ToLower(c.Error) {
			t.Errorf("%s names %q, which is not a profile code", c.ID, c.Error)
		}
		if _, isKind := profileCodes[c.Error]; isKind {
			t.Errorf("%s names a kind rather than a code", c.ID)
		}
	}
	codes := map[string]bool{}
	for _, code := range file.Codes {
		codes[code] = true
	}
	if len(named) != len(codes) {
		t.Errorf("the cases name %d codes and the file lists %d", len(named), len(codes))
	}
	for code := range named {
		if !codes[code] {
			t.Errorf("%s is named by a case and not listed", code)
		}
	}
	for _, code := range profileCodes {
		if !named[code] {
			t.Errorf("%s is never exercised", code)
		}
	}
}

func TestEveryKindHasAProfileCode(t *testing.T) {
	// The totality heti's boundary test enforces (@8zw78n0v), against the profile's codes. Go
	// cannot enumerate a package's constants by reflection, so this reads errors.go itself: every
	// exported Kind constant declared there must have a code, and nothing else may.
	parsed, err := parser.ParseFile(token.NewFileSet(), "errors.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{}
	ast.Inspect(parsed, func(node ast.Node) bool {
		spec, ok := node.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range spec.Names {
			if strings.HasPrefix(name.Name, "Kind") {
				literal := spec.Values[i].(*ast.BasicLit).Value
				declared[strings.Trim(literal, `"`)] = true
			}
		}
		return true
	})
	if len(declared) != len(profileCodes) {
		t.Errorf("errors.go declares %d kinds and %d have codes", len(declared), len(profileCodes))
	}
	for kind := range declared {
		if _, ok := profileCodes[kind]; !ok {
			t.Errorf("the kind %s has no profile code", kind)
		}
	}
}

// --- RFC 9421 B.2.6, which anchors the set to something no Bakobo party wrote ---

func TestRFC9421B26IsReproducedByteForByte(t *testing.T) {
	cases := loadKeri(t, "rfc9421.json").Cases
	ran := pinned(t, keriCounts, "keri/rfc9421.json", len(cases))
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			ran()
			base, err := SignatureBase(c.Request.Method, c.Request.URL, c.Request.Headers, c.Covered,
				SignatureParams{Created: c.Created, Keyid: c.Keyid})
			if err != nil {
				t.Fatal(err)
			}
			if string(base) != c.Expected.Base {
				t.Errorf("base mismatch\n got: %q\nwant: %q", base, c.Expected.Base)
			}
			key, err := FromSeed(mustHex(t, c.SeedHex))
			if err != nil {
				t.Fatal(err)
			}
			if got := base64.StdEncoding.EncodeToString(key.Sign(base)); got != c.Expected.Signature {
				t.Errorf("signature = %s, want %s", got, c.Expected.Signature)
			}
		})
	}
}

// --- the accept cases ---

func TestKeriRequestAcceptVectors(t *testing.T) {
	file := loadKeri(t, "requests.json")
	ran := pinned(t, keriCounts, "keri/requests.json", len(file.Cases))
	for _, c := range file.Cases {
		t.Run(c.ID, func(t *testing.T) {
			ran()
			if c.VerifiedByFiki != nil && !*c.VerifiedByFiki {
				// Carried as data: fiki's own vectors refuse missing padding (@2g4xxev9, @7ve9r2c6).
				// The base and signature are still the ones the message carries.
				if c.Why == "" || !slices.Contains(file.VerifyOnly, c.ID) {
					t.Error("a case fiki does not verify must say why and be verify_only")
				}
				signature := c.Expected.Signature
				signature += strings.Repeat("=", (4-len(signature)%4)%4)
				raw, err := base64.StdEncoding.DecodeString(signature)
				if err != nil {
					t.Fatal(err)
				}
				if !ed25519.Verify(keyFor(t, c.Expected.Keyid, file.Keys), []byte(c.Expected.Base), raw) {
					t.Error("the signature does not verify over the stated base")
				}
				return
			}
			verdict, err := keriVerify(c.Request, nil, c.Now, policyFor(t, file, c), file.Keys)
			if err != nil {
				t.Fatalf("expected this request to verify, got %v", err)
			}
			if verdict.Keyid != c.Expected.Keyid {
				t.Errorf("keyid = %q, want %q", verdict.Keyid, c.Expected.Keyid)
			}
			if got := serialized(t, verdict.Covered); !slices.Equal(got, c.Expected.Covered) {
				t.Errorf("covered = %v, want %v", got, c.Expected.Covered)
			}
			base, signature := expectedBase(t, c.Request, nil, file.Keys)
			if base != c.Expected.Base || signature != c.Expected.Signature {
				t.Errorf("base mismatch\n got: %q\nwant: %q", base, c.Expected.Base)
			}
		})
	}
}

func TestKeriResponseAcceptVectors(t *testing.T) {
	file := loadKeri(t, "responses.json")
	ran := pinned(t, keriCounts, "keri/responses.json", len(file.Cases))
	for _, c := range file.Cases {
		t.Run(c.ID, func(t *testing.T) {
			ran()
			// The request each response answers verifies in its own right first.
			if _, err := keriVerify(c.Request, nil, c.Now, policyFor(t, file, keriCase{}), file.Keys); err != nil {
				t.Fatalf("the request should verify: %v", err)
			}
			verdict, err := keriVerify(c.Request, c.Response, c.Now, policyFor(t, file, c), file.Keys)
			if err != nil {
				t.Fatalf("expected this response to verify, got %v", err)
			}
			if verdict.Keyid != c.Expected.Keyid {
				t.Errorf("keyid = %q, want %q", verdict.Keyid, c.Expected.Keyid)
			}
			if got := serialized(t, verdict.Covered); !slices.Equal(got, c.Expected.Covered) {
				t.Errorf("covered = %v, want %v", got, c.Expected.Covered)
			}
			base, signature := expectedBase(t, c.Request, c.Response, file.Keys)
			if base != c.Expected.Base || signature != c.Expected.Signature {
				t.Errorf("base mismatch\n got: %q\nwant: %q", base, c.Expected.Base)
			}
		})
	}
}

func TestTheSHA512CasesAreMarkedVerifyOnly(t *testing.T) {
	file := loadKeri(t, "requests.json")
	ids := map[string]bool{}
	for _, c := range file.Cases {
		ids[c.ID] = true
	}
	for _, id := range file.VerifyOnly {
		if !ids[id] {
			t.Errorf("verify_only names %s, which is not a case", id)
		}
	}
	for _, c := range file.Cases {
		digest := c.Request.Headers["Content-Digest"]
		if (digest != "" && !strings.HasPrefix(digest, "sha-256=")) || strings.Contains(digest, ",") {
			if !slices.Contains(file.VerifyOnly, c.ID) {
				t.Errorf("%s carries a digest a sha-256 signer cannot emit and is not verify_only", c.ID)
			}
		}
	}
}

// --- the refusals ---

func TestKeriRefusalVectors(t *testing.T) {
	// Each case has one defect and so one correct code under the profile's section 9 order.
	file := loadKeri(t, "refusals.json")
	ran := pinned(t, keriCounts, "keri/refusals.json", len(file.Cases))
	var policy keriPolicy
	if err := json.Unmarshal(file.Policy, &policy); err != nil {
		t.Fatal(err)
	}
	for _, c := range file.Cases {
		t.Run(c.ID, func(t *testing.T) {
			ran()
			if c.VerifiedByFiki != nil && !*c.VerifiedByFiki {
				// Carried as data (@4tkkp50h): fiki has no legacy mode to detect it with.
				if c.Error != "mode-mismatch" || c.Why == "" {
					t.Errorf("a case fiki does not verify must be a mode-mismatch that says why")
				}
				return
			}
			var err error
			if c.Kind == "sign-request" {
				key, keyErr := FromSeed(mustHex(t, c.SeedHex))
				if keyErr != nil {
					t.Fatal(keyErr)
				}
				_, err = SignRequest(key, c.Request.Method, c.Request.URL, c.Request.Headers, SignOptions{
					Body: c.Request.body(), Covered: c.Covered, Keyid: c.Keyid, Minimum: policy.RequestMinimum,
				})
			} else {
				_, err = keriVerify(c.Request, c.Response, c.Now, policyFor(t, file, c), file.Keys)
			}
			if err == nil {
				t.Fatalf("expected %s, got a verdict", c.Error)
			}
			if got := codeOf(t, err); got != c.Error {
				t.Errorf("code = %s, want %s (%v)", got, c.Error, err)
			}
		})
	}
}

// --- legacy material, which fiki carries and never verifies (@8vwrexxc) ---

type legacyCase struct {
	ID     string `json:"id"`
	Source struct {
		Repo      string `json:"repo"`
		Commit    string `json:"commit"`
		File      string `json:"file"`
		Lines     string `json:"lines"`
		Generated string `json:"generated"`
	} `json:"source"`
	Headers map[string]string `json:"headers"`
	Key     string            `json:"key"`
	Base    string            `json:"base"`
	SeedHex string            `json:"seed_hex"`
	// Raw, so that a key_state of null (generated, with no key state) differs from none at all
	// (pinned).
	KeyState       json.RawMessage `json:"key_state"`
	SufficientKeys json.RawMessage `json:"sufficient_keys"`
	Error          *string         `json:"error"`
}

type legacyKeyState struct {
	Keys      []string        `json:"keys"`
	Threshold json.RawMessage `json:"threshold"`
}

func TestLegacyVectorsCarryWhatALegacyVerifierNeedsAndTheirProvenance(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(keriDir, "legacy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []map[string]json.RawMessage `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	for _, fields := range file.Cases {
		for _, field := range []string{"kind", "method", "path", "headers", "key", "keyid", "created"} {
			if _, ok := fields[field]; !ok {
				t.Errorf("a legacy case lacks %s", field)
			}
		}
	}
	var cases struct{ Cases []legacyCase }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for i, c := range cases.Cases {
		if c.Source.Repo == "bakobo/fiki" {
			// Generated, not pinned (keri_vectors_format 7): the seed reproduces the signature.
			_, hasSufficient := file.Cases[i]["sufficient_keys"]
			if c.Source.File != "vectors/keri/generate.py" || c.Source.Generated == "" || c.SeedHex == "" ||
				c.KeyState == nil || !hasSufficient {
				t.Errorf("%s: incomplete generated case %+v", c.ID, c.Source)
			}
		} else {
			if c.Source.Repo != "WebOfTrust/keria" && c.Source.Repo != "WebOfTrust/signify-ts" {
				t.Errorf("%s: source repo %q", c.ID, c.Source.Repo)
			}
			if len(c.Source.Commit) != 40 || c.Source.File == "" || c.Source.Lines == "" {
				t.Errorf("%s: incomplete provenance %+v", c.ID, c.Source)
			}
			if c.KeyState != nil || c.Error != nil {
				t.Errorf("%s: a pinned case states a key state or an error", c.ID)
			}
		}
		if !strings.HasPrefix(c.Headers["Signature-Input"], "signify=") ||
			!strings.HasPrefix(c.Headers["Signature"], `indexed="?0";signify="0B`) {
			t.Errorf("%s: not a legacy header pair", c.ID)
		}
	}
}

func TestEachLegacySignatureVerifiesOverItsStatedBase(t *testing.T) {
	// Transcription check only: pure Ed25519 over the base the file states, no legacy logic.
	raw, err := os.ReadFile(filepath.Join(keriDir, "legacy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Cases []legacyCase }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	ran := pinned(t, keriCounts, "keri/legacy.json", len(file.Cases))
	for _, c := range file.Cases {
		t.Run(c.ID, func(t *testing.T) {
			ran()
			qb64 := strings.TrimSuffix(strings.SplitN(c.Headers["Signature"], `signify="`, 2)[1], `"`)
			signature := b64urlLoose(t, "AA"+qb64[2:])[2:]
			key := b64urlLoose(t, "A"+c.Key[1:])[1:]
			if !ed25519.Verify(key, []byte(c.Base), signature) {
				t.Error("the legacy signature does not verify over its stated base")
			}
		})
	}
}

func TestEachLegacyOutcomeAgreesWithItsKeyState(t *testing.T) {
	// Profile section 8 at version 1.2: any key that alone satisfies the threshold may sign. fiki
	// has no legacy verifier, so this checks the data: the key state reduces to the sufficient_keys
	// the case states, and the error follows from them and from who signed.
	raw, err := os.ReadFile(filepath.Join(keriDir, "legacy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Cases []legacyCase }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	codes := loadKeri(t, "refusals.json").Codes
	for _, c := range file.Cases {
		t.Run(c.ID, func(t *testing.T) {
			if c.KeyState == nil {
				return // pinned from KERIA or signify-ts: accepted under its stated key
			}
			var sufficient *[]string
			if err := json.Unmarshal(c.SufficientKeys, &sufficient); err != nil {
				t.Fatalf("sufficient_keys %s: %v", c.SufficientKeys, err)
			}
			var state *legacyKeyState
			if err := json.Unmarshal(c.KeyState, &state); err != nil {
				t.Fatal(err)
			}
			if state == nil {
				if sufficient != nil || c.Error == nil || *c.Error != "unknown-key" {
					t.Errorf("no key state, yet sufficient_keys %v and error %v", sufficient, c.Error)
				}
				return
			}
			// Written out here rather than taken from the generator, which made the case with its own.
			var alone []string
			var hex string
			var weights []string
			if json.Unmarshal(state.Threshold, &hex) == nil {
				if hex == "1" {
					alone = state.Keys
				}
			} else if err := json.Unmarshal(state.Threshold, &weights); err == nil && len(weights) == len(state.Keys) {
				for i, weight := range weights {
					w, ok := new(big.Rat).SetString(weight)
					if !ok {
						t.Fatalf("weight %q", weight)
					}
					if w.Cmp(big.NewRat(1, 1)) >= 0 {
						alone = append(alone, state.Keys[i])
					}
				}
			} else {
				t.Fatalf("threshold %s", state.Threshold)
			}
			if sufficient == nil || len(*sufficient) != len(alone) {
				t.Fatalf("sufficient_keys %v disagrees with the key state", sufficient)
			}
			raws := make([][]byte, len(alone))
			for i, key := range alone {
				raws[i] = b64urlLoose(t, "A"+key[1:])[1:]
				if !bytes.Equal(b64urlLoose(t, (*sufficient)[i]), raws[i]) {
					t.Errorf("sufficient_keys[%d] disagrees with the key state", i)
				}
			}
			qb64 := strings.TrimSuffix(strings.SplitN(c.Headers["Signature"], `signify="`, 2)[1], `"`)
			signature := b64urlLoose(t, "AA"+qb64[2:])[2:]
			switch {
			case len(alone) == 0:
				if c.Error == nil || *c.Error != "unsupported-signer" {
					t.Errorf("no key suffices alone, yet error %v", c.Error)
				}
			case c.Error != nil && *c.Error == "signature-mismatch":
				if slices.Contains(alone, c.Key) {
					t.Error("signed by a sufficient key, yet signature-mismatch")
				}
				for _, key := range raws {
					if ed25519.Verify(key, []byte(c.Base), signature) {
						t.Error("the signature verifies under a sufficient key")
					}
				}
			default:
				// Accepted, or a header refused before any key is tried, whose key state would accept.
				if !slices.Contains(alone, c.Key) {
					t.Errorf("signed by %s, which does not suffice alone, yet error %v", c.Key, c.Error)
				}
				if c.Error != nil && !slices.Contains(codes, *c.Error) {
					t.Errorf("error %q is not a profile code", *c.Error)
				}
			}
		})
	}
}

func paddingBitAlias(aid string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	value := strings.IndexByte(alphabet, aid[1])
	return aid[:1] + string(alphabet[value^0b010000]) + aid[2:]
}
