package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testAudience = "mesh"

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// testSigner signs compact JWTs and publishes its key as a JWK.
type testSigner struct {
	alg, kid string
	key      crypto.Signer
}

func newTestSigner(t *testing.T, alg, kid string) testSigner {
	t.Helper()
	var key crypto.Signer
	var err error
	switch a := jwtAlgorithms[alg]; a.kty {
	case "EC":
		key, err = ecdsa.GenerateKey(a.curve, rand.Reader)
	case "RSA":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "AKP":
		key, err = mldsa.GenerateKey(a.params)
	default:
		t.Fatalf("no signer for %q", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return testSigner{alg: alg, kid: kid, key: key}
}

func (s testSigner) jwk() map[string]any {
	k := map[string]any{"kid": s.kid, "alg": s.alg, "use": "sig"}
	switch pub := s.key.Public().(type) {
	case *ecdsa.PublicKey:
		size := (pub.Curve.Params().BitSize + 7) / 8
		k["kty"], k["crv"] = "EC", pub.Curve.Params().Name
		k["x"], k["y"] = b64(pub.X.FillBytes(make([]byte, size))), b64(pub.Y.FillBytes(make([]byte, size)))
	case *rsa.PublicKey:
		k["kty"], k["n"], k["e"] = "RSA", b64(pub.N.Bytes()), b64(big.NewInt(int64(pub.E)).Bytes())
	case *mldsa.PublicKey:
		k["kty"], k["pub"] = "AKP", b64(pub.Bytes())
	}
	return k
}

func (s testSigner) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	return s.signHeader(t, map[string]any{"alg": s.alg, "kid": s.kid, "typ": "JWT"}, claims)
}

func (s testSigner) signHeader(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := b64(h) + "." + b64(c)
	hash := jwtAlgorithms[s.alg].hash
	message := []byte(input)
	if hash != 0 {
		d := hash.New()
		d.Write(message)
		message = d.Sum(nil)
	}
	var sig []byte
	if key, ok := s.key.(*ecdsa.PrivateKey); ok {
		r, v, signErr := ecdsa.Sign(rand.Reader, key, message)
		if err = signErr; err == nil {
			size := (key.Curve.Params().BitSize + 7) / 8
			sig = append(r.FillBytes(make([]byte, size)), v.FillBytes(make([]byte, size))...)
		}
	} else {
		sig, err = s.key.Sign(rand.Reader, message, hash)
	}
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64(sig)
}

// testIssuer serves a discovery document and a key set.
type testIssuer struct {
	*httptest.Server
	mu      sync.Mutex
	keys    []map[string]any
	issuer  string // default the URL of the server
	jwksURI string // default /jwks
	fetches map[string]int
	fail    bool
}

func newTestIssuer(t *testing.T, start func(http.Handler) *httptest.Server, signers ...testSigner) *testIssuer {
	t.Helper()
	i := &testIssuer{fetches: map[string]int{}}
	i.publish(signers...)
	i.Server = start(http.HandlerFunc(i.serve))
	i.Config.ErrorLog = log.New(io.Discard, "", 0) // Some tests cause a rejected handshake.
	t.Cleanup(i.Close)
	return i
}

func (i *testIssuer) serve(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.fetches[r.URL.Path]++
	switch {
	case i.fail:
		http.Error(w, "down", http.StatusServiceUnavailable)
	case r.URL.Path == "/.well-known/openid-configuration":
		issuer, uri := i.issuer, i.jwksURI
		if issuer == "" {
			issuer = i.URL
		}
		if uri == "" {
			uri = i.URL + "/jwks"
		}
		json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "jwks_uri": uri})
	case r.URL.Path == "/jwks":
		json.NewEncoder(w).Encode(map[string]any{"keys": i.keys})
	case r.URL.Path == "/redirect":
		http.Redirect(w, r, "/jwks", http.StatusFound)
	default:
		http.NotFound(w, r)
	}
}

func (i *testIssuer) publish(signers ...testSigner) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.keys = nil
	for _, s := range signers {
		i.keys = append(i.keys, s.jwk())
	}
}

func (i *testIssuer) set(change func()) {
	i.mu.Lock()
	defer i.mu.Unlock()
	change()
}

func (i *testIssuer) count(path string) int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.fetches[path]
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock { return &testClock{now: time.Unix(1_900_000_000, 0)} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func testClaims(issuer string, now time.Time) map[string]any {
	return map[string]any{
		"iss": issuer, "aud": []string{"other", testAudience}, "sub": "actor/dev/worker",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"actor.ate.dev": map[string]any{"atespace": "dev", "actorName": "worker", "actorUID": "u1"},
	}
}

func testJWTVerifier(t *testing.T, i *testIssuer, c *testClock, change func(*actorJWTOptions)) *actorJWTVerifier {
	t.Helper()
	opts := actorJWTOptions{
		Issuer: i.URL, Audience: testAudience, HTTPClient: i.Client(), Now: c.Now, Logger: slog.New(slog.DiscardHandler),
	}
	if change != nil {
		change(&opts)
	}
	v, err := newActorJWTVerifier(opts)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func requireReason(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatalf("valid token: %v", err)
		}
		return
	}
	if err == nil || rejectReason(err) != want {
		t.Fatalf("got %v, want reason %q", err, want)
	}
}

func TestVerifyEachAlgorithm(t *testing.T) {
	c := newTestClock()
	signers := map[string]testSigner{}
	for alg := range jwtAlgorithms {
		signers[alg] = newTestSigner(t, alg, "key-"+alg)
	}
	i := newTestIssuer(t, httptest.NewServer, slices.Collect(maps.Values(signers))...)
	v := testJWTVerifier(t, i, c, nil)
	for alg, s := range signers {
		t.Run(alg, func(t *testing.T) {
			token := s.sign(t, testClaims(i.URL, c.Now()))
			id, err := v.Verify(t.Context(), token)
			requireReason(t, err, "")
			want := actorIdentity{Subject: "actor/dev/worker", Atespace: "dev", ActorName: "worker", ActorUID: "u1", Expiry: c.Now().Add(10 * time.Minute)}
			if !id.Expiry.Equal(want.Expiry) {
				t.Fatalf("expiry %s, want %s", id.Expiry, want.Expiry)
			}
			if id.Expiry = want.Expiry; id != want {
				t.Fatalf("got %+v", id)
			}

			parts := strings.Split(token, ".")
			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatal(err)
			}
			flipped := slices.Clone(sig)
			flipped[len(flipped)/2] ^= 1
			claims := testClaims(i.URL, c.Now())
			claims["sub"] = "actor/dev/admin"
			forged := strings.Split(s.sign(t, claims), ".")[1]
			for name, bad := range map[string]string{
				"flipped":       parts[0] + "." + parts[1] + "." + b64(flipped),
				"short":         parts[0] + "." + parts[1] + "." + b64(sig[1:]),
				"long":          parts[0] + "." + parts[1] + "." + b64(append(slices.Clone(sig), 0)),
				"empty":         parts[0] + "." + parts[1] + ".",
				"other payload": parts[0] + "." + forged + "." + parts[2],
				// Same kid and algorithm, but a key that the issuer never published.
				"other key": newTestSigner(t, alg, s.kid).sign(t, testClaims(i.URL, c.Now())),
			} {
				t.Run(name, func(t *testing.T) {
					_, err := v.Verify(t.Context(), bad)
					requireReason(t, err, reasonSignature)
				})
			}
		})
	}
	if n := i.count("/jwks"); n != 1 {
		t.Fatalf("got %d key set fetches", n)
	}
}

// The vector comes from RFC 9964, so it does not depend on the signer above.
func TestMLDSA65KnownAnswer(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9964-ml-dsa-65.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		JWK map[string]any `json:"jwk"`
		JWS string         `json:"jws"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	i := newTestIssuer(t, httptest.NewServer)
	i.set(func() { i.keys = []map[string]any{vector.JWK} })
	v := testJWTVerifier(t, i, newTestClock(), nil)
	// The payload is a sentence. A valid signature takes the token as far as
	// the claims.
	_, err = v.Verify(t.Context(), vector.JWS)
	requireReason(t, err, reasonMalformed)
	parts := strings.Split(vector.JWS, ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	key, _, _, _ := v.cached(vector.JWK["kid"].(string))
	if !jwtAlgorithms["ML-DSA-65"].verify(key.key, []byte(parts[0]+"."+parts[1]), sig) {
		t.Fatal("refused the signature of the RFC")
	}
	_, err = v.Verify(t.Context(), parts[0]+"."+b64([]byte("{}"))+"."+parts[2])
	requireReason(t, err, reasonSignature)
}

// The signature covers the token itself, without a prehash or a context.
func TestMLDSARefusesAContext(t *testing.T) {
	c := newTestClock()
	s := newTestSigner(t, "ML-DSA-65", "k")
	i := newTestIssuer(t, httptest.NewServer, s)
	token := s.sign(t, testClaims(i.URL, c.Now()))
	input := token[:strings.LastIndex(token, ".")]
	sig, err := s.key.Sign(rand.Reader, []byte(input), &mldsa.Options{Context: "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = testJWTVerifier(t, i, c, nil).Verify(t.Context(), input+"."+b64(sig))
	requireReason(t, err, reasonSignature)
}

func TestVerifyClaims(t *testing.T) {
	c := newTestClock()
	s := newTestSigner(t, "ES256", "k")
	i := newTestIssuer(t, httptest.NewServer, s)
	v := testJWTVerifier(t, i, c, nil)
	at := func(d time.Duration) int64 { return c.Now().Add(d).Unix() }
	actor := func(space, name, uid string) map[string]any {
		return map[string]any{"atespace": space, "actorName": name, "actorUID": uid}
	}
	for name, tc := range map[string]struct {
		set  map[string]any // nil deletes the claim
		want string
	}{
		"valid":                  {nil, ""},
		"string audience":        {map[string]any{"aud": testAudience}, ""},
		"other audience":         {map[string]any{"aud": []string{"other"}}, reasonAudience},
		"other string audience":  {map[string]any{"aud": "mesh2"}, reasonAudience},
		"no audience":            {map[string]any{"aud": nil}, reasonAudience},
		"numeric audience":       {map[string]any{"aud": 1}, reasonAudience},
		"other issuer":           {map[string]any{"iss": i.URL + "/"}, reasonIssuer},
		"no issuer":              {map[string]any{"iss": nil}, reasonIssuer},
		"expired within skew":    {map[string]any{"exp": at(-29 * time.Second)}, ""},
		"expired at skew":        {map[string]any{"exp": at(-30 * time.Second)}, reasonExpired},
		"no expiry":              {map[string]any{"exp": nil}, reasonExpired},
		"negative expiry":        {map[string]any{"exp": -1}, reasonExpired},
		"expiry past year 9999":  {map[string]any{"exp": 1e18}, reasonExpired},
		"string expiry":          {map[string]any{"exp": "1900000600"}, reasonMalformed},
		"not before at skew":     {map[string]any{"nbf": at(30 * time.Second)}, ""},
		"not before beyond skew": {map[string]any{"nbf": at(31 * time.Second)}, reasonNotYetValid},
		"no not before":          {map[string]any{"nbf": nil}, ""},
		"subject of other actor": {map[string]any{"sub": "actor/dev/other"}, reasonSubject},
		"no subject":             {map[string]any{"sub": nil}, reasonSubject},
		"no actor":               {map[string]any{"actor.ate.dev": nil}, reasonSubject},
		"empty atespace":         {map[string]any{"sub": "actor//worker", "actor.ate.dev": actor("", "worker", "u1")}, reasonSubject},
		"empty actor name":       {map[string]any{"sub": "actor/dev/", "actor.ate.dev": actor("dev", "", "u1")}, reasonSubject},
		"empty actor UID":        {map[string]any{"actor.ate.dev": actor("dev", "worker", "")}, reasonActorUID},
		"worker for actor": {map[string]any{
			"sub": "worker-for-actor/dev/worker", "actor.ate.dev": nil, "worker-for-actor.ate.dev": actor("dev", "worker", "u1"),
		}, reasonSubject},
		"actor and worker": {map[string]any{"worker-for-actor.ate.dev": actor("dev", "worker", "u1")}, reasonSubject},
	} {
		t.Run(name, func(t *testing.T) {
			claims := testClaims(i.URL, c.Now())
			for k, value := range tc.set {
				if value == nil {
					delete(claims, k)
				} else {
					claims[k] = value
				}
			}
			id, err := v.Verify(t.Context(), s.sign(t, claims))
			requireReason(t, err, tc.want)
			if err != nil && id != (actorIdentity{}) {
				t.Fatalf("a rejected token returned %+v", id)
			}
		})
	}
}

func TestVerifyRejectsMalformedTokens(t *testing.T) {
	c := newTestClock()
	s, r := newTestSigner(t, "ES256", "k"), newTestSigner(t, "RS256", "r")
	i := newTestIssuer(t, httptest.NewServer, s, r)
	v := testJWTVerifier(t, i, c, nil)
	claims := testClaims(i.URL, c.Now())
	valid := s.sign(t, claims)
	payload := strings.Split(valid, ".")[1]
	large := testClaims(i.URL, c.Now())
	large["pad"] = strings.Repeat("x", maxTokenBytes)
	unsigned := func(header string) string { return b64([]byte(header)) + "." + payload + "." }
	// The public key is not a secret, so a signer must not select HMAC or
	// another type of key.
	confused := testSigner{alg: "RS256", kid: "k", key: r.key}
	for name, tc := range map[string]struct{ token, want string }{
		"empty":            {"", reasonMalformed},
		"two parts":        {"a.b", reasonMalformed},
		"four parts":       {valid + ".x", reasonMalformed},
		"header not JSON":  {"eA." + payload + ".eA", reasonMalformed},
		"padded signature": {valid + "==", reasonMalformed},
		"line break":       {valid + "\n", reasonMalformed},
		"too large":        {s.sign(t, large), reasonMalformed},
		"critical header":  {s.signHeader(t, map[string]any{"alg": "ES256", "kid": "k", "crit": []string{"b64"}, "b64": false}, claims), reasonMalformed},
		"no algorithm":     {unsigned(`{"kid":"k"}`), reasonAlgorithm},
		"none":             {unsigned(`{"alg":"none","kid":"k"}`), reasonAlgorithm},
		"HMAC":             {unsigned(`{"alg":"HS256","kid":"r"}`), reasonAlgorithm},
		"RSA for EC key":   {confused.sign(t, claims), reasonAlgorithm},
		"RS512 for RS256":  {testSigner{alg: "RS512", kid: "r", key: r.key}.sign(t, claims), reasonAlgorithm},
		"no kid":           {s.signHeader(t, map[string]any{"alg": "ES256"}, claims), reasonUnknownKey},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(t.Context(), tc.token)
			requireReason(t, err, tc.want)
			if tc.token != "" && strings.Contains(err.Error(), payload) {
				t.Fatal("the error holds a part of the token")
			}
		})
	}
}

func TestAllowedAlgs(t *testing.T) {
	c := newTestClock()
	pq, ec := newTestSigner(t, "ML-DSA-65", "pq"), newTestSigner(t, "ES256", "ec")
	i := newTestIssuer(t, httptest.NewServer, pq, ec)
	v := testJWTVerifier(t, i, c, func(o *actorJWTOptions) { o.AllowedAlgs = []string{"ML-DSA-65"} })
	_, err := v.Verify(t.Context(), pq.sign(t, testClaims(i.URL, c.Now())))
	requireReason(t, err, "")
	_, err = v.Verify(t.Context(), ec.sign(t, testClaims(i.URL, c.Now())))
	requireReason(t, err, reasonAlgorithm)
}

func TestParseJSONWebKey(t *testing.T) {
	jwk := func(alg string, change map[string]any) map[string]any {
		k := newTestSigner(t, alg, "k").jwk()
		for name, value := range change {
			if value == nil {
				delete(k, name)
			} else {
				k[name] = value
			}
		}
		return k
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The verifier must also refuse keys that crypto/rsa cannot create.
	modulus := func(bits uint) string {
		return b64(new(big.Int).SetBit(big.NewInt(1), int(bits-1), 1).Bytes())
	}
	for name, tc := range map[string]struct {
		jwk  map[string]any
		algs []string // nil refuses the key
	}{
		"P-256":                 {jwk("ES256", nil), []string{"ES256"}},
		"P-256 without alg":     {jwk("ES256", map[string]any{"alg": nil, "use": nil}), []string{"ES256"}},
		"P-384 without alg":     {jwk("ES384", map[string]any{"alg": nil}), []string{"ES384"}},
		"P-256 with ES384":      {jwk("ES256", map[string]any{"alg": "ES384"}), nil},
		"P-384 as P-256":        {jwk("ES384", map[string]any{"crv": "P-256", "alg": nil}), nil},
		"P-521":                 {testSigner{alg: "ES512", kid: "k", key: p521}.jwk(), nil},
		"point off the curve":   {jwk("ES256", map[string]any{"x": b64(make([]byte, 32))}), nil},
		"short coordinate":      {jwk("ES256", map[string]any{"x": b64(make([]byte, 31))}), nil},
		"RSA 2048":              {jwk("RS384", nil), []string{"RS384"}},
		"RSA without alg":       {jwk("RS256", map[string]any{"alg": nil}), []string{"RS256", "RS384", "RS512"}},
		"RSA with PS256":        {jwk("RS256", map[string]any{"alg": "PS256"}), nil},
		"RSA 2047":              {jwk("RS256", map[string]any{"n": modulus(2047)}), nil},
		"RSA exponent 1":        {jwk("RS256", map[string]any{"e": b64([]byte{1})}), nil},
		"RSA without exponent":  {jwk("RS256", map[string]any{"e": nil}), nil},
		"RSA large exponent":    {jwk("RS256", map[string]any{"e": b64([]byte{1, 0, 0, 0, 1})}), nil},
		"ML-DSA-65":             {jwk("ML-DSA-65", nil), []string{"ML-DSA-65"}},
		"ML-DSA-65 without use": {jwk("ML-DSA-65", map[string]any{"use": nil}), []string{"ML-DSA-65"}},
		"AKP without alg":       {jwk("ML-DSA-65", map[string]any{"alg": nil}), nil},
		"AKP with ES256":        {jwk("ML-DSA-65", map[string]any{"alg": "ES256"}), nil},
		"AKP of another size":   {jwk("ML-DSA-65", map[string]any{"alg": "ML-DSA-87"}), nil},
		"AKP without pub":       {jwk("ML-DSA-65", map[string]any{"pub": nil}), nil},
		"AKP for encryption":    {jwk("ML-DSA-65", map[string]any{"use": "enc"}), nil},
		"EC with ML-DSA":        {jwk("ES256", map[string]any{"alg": "ML-DSA-65"}), nil},
		"no kid":                {jwk("ES256", map[string]any{"kid": nil}), nil},
		"symmetric":             {map[string]any{"kty": "oct", "kid": "k", "k": "AAAA"}, nil},
	} {
		raw, err := json.Marshal(tc.jwk)
		if err != nil {
			t.Fatal(err)
		}
		var key jsonWebKey
		if err := json.Unmarshal(raw, &key); err != nil {
			t.Fatal(err)
		}
		got, err := key.parse()
		slices.Sort(got.algs)
		if (err == nil) != (tc.algs != nil) || !slices.Equal(got.algs, tc.algs) {
			t.Errorf("%s: %v, %v; want %v", name, got.algs, err, tc.algs)
		}
	}
}

func TestUnusableKeysAreSkipped(t *testing.T) {
	c := newTestClock()
	first, second := newTestSigner(t, "ES256", "k"), newTestSigner(t, "ES256", "k")
	i := newTestIssuer(t, httptest.NewServer, first, second)
	i.set(func() { i.keys = append([]map[string]any{{"kty": "oct", "kid": "o"}}, i.keys...) })
	v := testJWTVerifier(t, i, c, nil)
	_, err := v.Verify(t.Context(), first.sign(t, testClaims(i.URL, c.Now())))
	requireReason(t, err, "")
	_, err = v.Verify(t.Context(), second.sign(t, testClaims(i.URL, c.Now())))
	requireReason(t, err, reasonSignature)
}

func TestUnknownKidRefetchIsLimited(t *testing.T) {
	c := newTestClock()
	old, next := newTestSigner(t, "ES256", "old"), newTestSigner(t, "ML-DSA-65", "next")
	i := newTestIssuer(t, httptest.NewServer, old)
	v := testJWTVerifier(t, i, c, nil)
	verify := func(s testSigner) error {
		_, err := v.Verify(t.Context(), s.sign(t, testClaims(i.URL, c.Now())))
		return err
	}
	requireReason(t, verify(old), "")
	i.publish(old, next)
	for range 5 {
		requireReason(t, verify(next), reasonUnknownKey)
	}
	c.advance(29 * time.Second)
	requireReason(t, verify(next), reasonUnknownKey)
	if n := i.count("/jwks"); n != 1 {
		t.Fatalf("got %d fetches before MinRefetch", n)
	}
	c.advance(time.Second)
	requireReason(t, verify(next), "")

	// A key that the issuer removes ends with the next fetch.
	i.publish(next)
	if err := v.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	c.advance(time.Minute)
	requireReason(t, verify(old), reasonUnknownKey)

	// An outage keeps cached keys working, while unresolved keys fail as
	// unavailable (not invalid caller credentials) until a refresh succeeds.
	i.set(func() { i.fail = true })
	c.advance(time.Minute)
	requireReason(t, verify(old), reasonKeysUnavailable)
	requireReason(t, verify(next), "")

	// Once the issuer recovers and a refresh succeeds, unknown keys are again
	// rejected as unknown_key.
	i.set(func() { i.fail = false })
	c.advance(time.Minute)
	requireReason(t, verify(old), reasonUnknownKey)
	requireReason(t, verify(next), "")
}

func TestConcurrentUnknownKidFetchesOnce(t *testing.T) {
	c := newTestClock()
	s := newTestSigner(t, "ES256", "k")
	i := newTestIssuer(t, httptest.NewServer, s)
	v := testJWTVerifier(t, i, c, nil)
	token := s.sign(t, testClaims(i.URL, c.Now()))
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := v.Verify(t.Context(), token); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := i.count("/jwks"); n != 1 {
		t.Fatalf("got %d fetches", n)
	}
}

func TestKeysUnavailable(t *testing.T) {
	c := newTestClock()
	s := newTestSigner(t, "ES256", "k")
	i := newTestIssuer(t, httptest.NewServer, s)
	i.set(func() { i.fail = true })
	v := testJWTVerifier(t, i, c, nil)
	token := s.sign(t, testClaims(i.URL, c.Now()))
	_, err := v.Verify(t.Context(), token)
	requireReason(t, err, reasonKeysUnavailable)
	i.set(func() { i.fail = false })
	_, err = v.Verify(t.Context(), token)
	requireReason(t, err, reasonKeysUnavailable)
	c.advance(30 * time.Second)
	_, err = v.Verify(t.Context(), token)
	requireReason(t, err, "")
}

func TestDiscovery(t *testing.T) {
	c := newTestClock()
	s := newTestSigner(t, "ES256", "k")
	i := newTestIssuer(t, httptest.NewServer, s)
	refresh := func(change func(*actorJWTOptions)) error {
		return testJWTVerifier(t, i, c, change).Refresh(t.Context())
	}
	if err := refresh(nil); err != nil {
		t.Fatal(err)
	}
	i.set(func() { i.issuer = "https://other.example" })
	if err := refresh(nil); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("accepted another issuer: %v", err)
	}
	i.set(func() { i.issuer, i.jwksURI = "", "file:///etc/passwd" })
	if err := refresh(nil); err == nil || !strings.Contains(err.Error(), "jwks_uri") {
		t.Fatalf("accepted a file URL: %v", err)
	}
	// A direct key set needs no discovery, and the issuer is then only a name.
	before := i.count("/.well-known/openid-configuration")
	v := testJWTVerifier(t, i, c, func(o *actorJWTOptions) { o.Issuer, o.JWKSURL = "cluster", i.URL+"/jwks" })
	_, err := v.Verify(t.Context(), s.sign(t, testClaims("cluster", c.Now())))
	requireReason(t, err, "")
	if n := i.count("/.well-known/openid-configuration"); n != before {
		t.Fatal("used discovery with a direct key set URL")
	}
}

func TestActorJWTOptions(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	for name, opts := range map[string]actorJWTOptions{
		"no issuer":         {Audience: "a"},
		"no audience":       {Issuer: "https://idp"},
		"http issuer":       {Issuer: "http://idp", Audience: "a"},
		"named issuer":      {Issuer: "cluster", Audience: "a"},
		"http key set":      {Issuer: "https://idp", Audience: "a", JWKSURL: "http://idp/jwks"},
		"credentials":       {Issuer: "https://idp", Audience: "a", JWKSURL: "https://u:p@idp/jwks"},
		"unknown algorithm": {Issuer: "https://idp", Audience: "a", AllowedAlgs: []string{"ES256", "HS256"}},
		"missing CA":        {Issuer: "https://idp", Audience: "a", CAFile: missing},
	} {
		if _, err := newActorJWTVerifier(opts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := newActorJWTVerifier(actorJWTOptions{Issuer: "https://idp", Audience: "a"}); err != nil {
		t.Fatal(err)
	}
}

// The verifier trusts the current content of the CA file and never follows a
// redirect.
func TestKeySetTLS(t *testing.T) {
	c := newTestClock()
	s := newTestSigner(t, "ES256", "k")
	i := newTestIssuer(t, httptest.NewTLSServer, s)
	_, _, otherCA, _ := makeTestCert(t, 1, true, nil, nil, 0)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	writeFiles(t, map[string][]byte{ca: otherCA})
	v := testJWTVerifier(t, i, c, func(o *actorJWTOptions) { o.HTTPClient, o.CAFile = nil, ca })
	if err := v.Refresh(t.Context()); err == nil {
		t.Fatal("trusted a server that the CA file does not sign")
	}
	writeFiles(t, map[string][]byte{ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.Certificate().Raw})})
	if err := v.Refresh(t.Context()); err != nil {
		t.Fatalf("after the CA rotation: %v", err)
	}
	redirected := testJWTVerifier(t, i, c, func(o *actorJWTOptions) {
		o.HTTPClient, o.CAFile, o.JWKSURL = nil, ca, i.URL+"/redirect"
	})
	if err := redirected.Refresh(t.Context()); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("followed a redirect: %v", err)
	}
}

func TestRunRefreshesUntilCancelled(t *testing.T) {
	s := newTestSigner(t, "ES256", "k")
	i := newTestIssuer(t, httptest.NewServer, s)
	v := testJWTVerifier(t, i, newTestClock(), func(o *actorJWTOptions) { o.RefreshInterval = time.Millisecond })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		v.Run(ctx)
	}()
	for deadline := time.Now().Add(10 * time.Second); i.count("/jwks") < 3; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no periodic refresh")
		}
	}
	cancel()
	<-done
}
