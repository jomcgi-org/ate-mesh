package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	_ "crypto/sha256" // registers crypto.SHA256
	_ "crypto/sha512" // registers crypto.SHA384 and crypto.SHA512
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// actorIdentity is the actor that a verified token names.
type actorIdentity struct {
	Subject   string
	Atespace  string
	ActorName string
	ActorUID  string
	Expiry    time.Time
}

// jwtError is a rejected token. Reason is one of a fixed set and never holds
// a part of the token.
type jwtError struct{ Reason string }

func (e *jwtError) Error() string { return "actor JWT rejected: " + e.Reason }

const (
	reasonMalformed       = "malformed"
	reasonAlgorithm       = "algorithm"
	reasonUnknownKey      = "unknown_key"
	reasonSignature       = "signature"
	reasonIssuer          = "issuer"
	reasonAudience        = "audience"
	reasonExpired         = "expired"
	reasonNotYetValid     = "not_yet_valid"
	reasonSubject         = "subject"
	reasonActorUID        = "actor_uid"
	reasonKeysUnavailable = "keys_unavailable"
)

func reject(reason string) error { return &jwtError{Reason: reason} }

func rejectReason(err error) string {
	if e, ok := errors.AsType[*jwtError](err); ok {
		return e.Reason
	}
	return ""
}

const (
	// jwtClockSkew tolerates small clock differences with the issuer.
	jwtClockSkew = 30 * time.Second
	// jwksFetchTimeout bounds one fetch of the discovery document and key set.
	jwksFetchTimeout = 10 * time.Second
	// maxTokenBytes bounds the work on an unverified token. An ML-DSA-87
	// signature takes about 6.2 KB of it.
	maxTokenBytes = 16 << 10
	minRSABits    = 2048
)

// jwtAlgorithm is a JWS algorithm and the only kind of key it accepts.
type jwtAlgorithm struct {
	kty    string
	hash   crypto.Hash      // EC and RSA
	curve  elliptic.Curve   // EC
	params mldsa.Parameters // AKP
}

var jwtAlgorithms = map[string]jwtAlgorithm{
	"ES256":     {kty: "EC", hash: crypto.SHA256, curve: elliptic.P256()},
	"ES384":     {kty: "EC", hash: crypto.SHA384, curve: elliptic.P384()},
	"RS256":     {kty: "RSA", hash: crypto.SHA256},
	"RS384":     {kty: "RSA", hash: crypto.SHA384},
	"RS512":     {kty: "RSA", hash: crypto.SHA512},
	"ML-DSA-44": {kty: "AKP", params: mldsa.MLDSA44()},
	"ML-DSA-65": {kty: "AKP", params: mldsa.MLDSA65()},
	"ML-DSA-87": {kty: "AKP", params: mldsa.MLDSA87()},
}

type actorJWTOptions struct {
	Issuer   string
	Audience string
	// JWKSURL is the key set. Empty finds it through OIDC discovery at Issuer.
	JWKSURL string
	// CAFile verifies the key server; empty uses the system roots. Each fetch
	// reads it again, so a rotated bundle needs no restart.
	CAFile string
	// AllowedAlgs limits the accepted algorithms. Empty accepts each supported one.
	AllowedAlgs []string
	// HTTPClient replaces the client built from CAFile, and permits http URLs (tests).
	HTTPClient      *http.Client
	RefreshInterval time.Duration
	// MinRefetch is the least time between two fetches that an unknown kid can
	// cause, so invalid tokens cannot overload the issuer.
	MinRefetch time.Duration
	Logger     *slog.Logger
	Now        func() time.Time
}

type verificationKey struct {
	key  crypto.PublicKey
	algs []string // the algorithms that the key can verify
}

// actorJWTVerifier checks the actor JWTs of Agent Substrate against the
// published keys of their issuer.
type actorJWTVerifier struct {
	opts    actorJWTOptions
	allowed map[string]bool

	fetchMu sync.Mutex // one fetch at a time

	mu           sync.RWMutex
	keys         map[string]verificationKey
	lastFetch    time.Time
	lastFetchErr error
}

func newActorJWTVerifier(opts actorJWTOptions) (*actorJWTVerifier, error) {
	if opts.Issuer == "" || opts.Audience == "" {
		return nil, errors.New("the actor JWT issuer and audience are required")
	}
	if opts.JWKSURL != "" {
		if err := opts.checkURL(opts.JWKSURL); err != nil {
			return nil, fmt.Errorf("actor JWT JWKS URL: %w", err)
		}
	} else if err := opts.checkURL(opts.Issuer); err != nil {
		return nil, fmt.Errorf("actor JWT issuer: %w", err)
	}
	allowed := make(map[string]bool)
	for _, alg := range opts.AllowedAlgs {
		if _, ok := jwtAlgorithms[alg]; !ok {
			return nil, fmt.Errorf("unsupported actor JWT algorithm %q: expected one of %s",
				alg, strings.Join(slices.Sorted(maps.Keys(jwtAlgorithms)), ", "))
		}
		allowed[alg] = true
	}
	if len(allowed) == 0 {
		for alg := range jwtAlgorithms {
			allowed[alg] = true
		}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.RefreshInterval <= 0 {
		opts.RefreshInterval = 5 * time.Minute
	}
	if opts.MinRefetch <= 0 {
		opts.MinRefetch = 30 * time.Second
	}
	if _, err := opts.client(); err != nil {
		return nil, err
	}
	return &actorJWTVerifier{opts: opts, allowed: allowed}, nil
}

func (o actorJWTOptions) checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" ||
		(u.Scheme != "https" && (o.HTTPClient == nil || u.Scheme != "http")) {
		return errors.New("expected an https URL")
	}
	return nil
}

// client trusts what CAFile holds now, because the kubelet replaces the file
// in place. It serves one fetch, so it keeps no connection.
func (o actorJWTOptions) client() (*http.Client, error) {
	if o.HTTPClient != nil {
		return o.HTTPClient, nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableKeepAlives = true
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if o.CAFile != "" {
		pem, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read actor JWT CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("the actor JWT CA file holds no certificates")
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// Run refreshes the key set until ctx ends, so a key that the issuer publishes
// ahead of its use is known before the first token.
func (v *actorJWTVerifier) Run(ctx context.Context) {
	ticker := time.NewTicker(v.opts.RefreshInterval)
	defer ticker.Stop()
	for {
		if err := v.Refresh(ctx); err != nil && ctx.Err() == nil {
			v.opts.Logger.Error("actor JWT key set refresh failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Refresh fetches the key set. After a failure, the previous keys stay in use.
func (v *actorJWTVerifier) Refresh(ctx context.Context) error {
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	return v.fetchLocked(ctx)
}

func (v *actorJWTVerifier) fetchLocked(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, jwksFetchTimeout)
	defer cancel()
	v.mu.Lock()
	v.lastFetch = v.opts.Now()
	v.mu.Unlock()
	keys, err := v.fetchKeys(ctx)
	v.mu.Lock()
	if err != nil {
		v.lastFetchErr = err
	} else {
		v.keys = keys
		v.lastFetchErr = nil
	}
	v.mu.Unlock()
	return err
}

func (v *actorJWTVerifier) fetchKeys(ctx context.Context) (map[string]verificationKey, error) {
	client, err := v.opts.client()
	if err != nil {
		return nil, err
	}
	jwksURL := v.opts.JWKSURL
	if jwksURL == "" {
		if jwksURL, err = v.discover(ctx, client); err != nil {
			return nil, fmt.Errorf("discovery: %w", err)
		}
	}
	var set struct {
		Keys []jsonWebKey `json:"keys"`
	}
	if err := getJSON(ctx, client, jwksURL, &set); err != nil {
		return nil, fmt.Errorf("key set: %w", err)
	}
	keys := make(map[string]verificationKey, len(set.Keys))
	for _, jwk := range set.Keys {
		key, err := jwk.parse()
		if err == nil {
			key.algs = slices.DeleteFunc(key.algs, func(alg string) bool { return !v.allowed[alg] })
			if len(key.algs) == 0 {
				err = errors.New("algorithm is not allowed")
			} else if _, ok := keys[jwk.Kid]; ok {
				err = errors.New("duplicate kid")
			}
		}
		if err != nil {
			v.opts.Logger.Warn("actor JWT key skipped", "kid", jwk.Kid, "err", err)
			continue
		}
		keys[jwk.Kid] = key
	}
	if len(keys) == 0 {
		return nil, errors.New("key set has no usable keys")
	}
	return keys, nil
}

func (v *actorJWTVerifier) discover(ctx context.Context, client *http.Client) (string, error) {
	var document struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := getJSON(ctx, client, strings.TrimRight(v.opts.Issuer, "/")+"/.well-known/openid-configuration", &document); err != nil {
		return "", err
	}
	if document.Issuer != v.opts.Issuer {
		return "", errors.New("issuer does not match the configured issuer")
	}
	if err := v.opts.checkURL(document.JWKSURI); err != nil {
		return "", fmt.Errorf("jwks_uri: %w", err)
	}
	return document.JWKSURI, nil
}

func getJSON(ctx context.Context, client *http.Client, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func (v *actorJWTVerifier) cached(kid string) (key verificationKey, ok, loaded bool, fetchErr error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	key, ok = v.keys[kid]
	return key, ok, v.keys != nil, v.lastFetchErr
}

// key returns the key for kid. An unknown kid fetches the key set again, at
// most once in each MinRefetch.
func (v *actorJWTVerifier) key(ctx context.Context, kid string) (verificationKey, error) {
	if key, ok, _, _ := v.cached(kid); ok {
		return key, nil
	}
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	key, ok, loaded, fetchErr := v.cached(kid)
	if ok {
		return key, nil
	}
	v.mu.RLock()
	last := v.lastFetch
	v.mu.RUnlock()
	if last.IsZero() || v.opts.Now().Sub(last) >= v.opts.MinRefetch {
		// A caller that leaves must not end the fetch, because the fetch
		// already used the turn of this MinRefetch.
		if err := v.fetchLocked(context.WithoutCancel(ctx)); err != nil {
			v.opts.Logger.Error("actor JWT key set fetch failed", "err", err)
		}
		if key, ok, loaded, fetchErr = v.cached(kid); ok {
			return key, nil
		}
	}
	if !loaded || fetchErr != nil {
		return verificationKey{}, reject(reasonKeysUnavailable)
	}
	return verificationKey{}, reject(reasonUnknownKey)
}

type actorClaims struct {
	Issuer    string          `json:"iss"`
	Subject   string          `json:"sub"`
	Audience  json.RawMessage `json:"aud"`
	Expiry    *float64        `json:"exp"`
	NotBefore *float64        `json:"nbf"`
	Actor     *struct {
		Atespace  string `json:"atespace"`
		ActorName string `json:"actorName"`
		ActorUID  string `json:"actorUID"`
	} `json:"actor.ate.dev"`
	WorkerForActor json.RawMessage `json:"worker-for-actor.ate.dev"`
}

// Verify checks the signature, issuer, audience, lifetime and subject of an
// actor JWT. The same keys sign worker-for-actor tokens, which it refuses.
func (v *actorJWTVerifier) Verify(ctx context.Context, raw string) (actorIdentity, error) {
	c, err := v.verifiedClaims(ctx, raw)
	if err != nil {
		return actorIdentity{}, err
	}
	if c.Issuer != v.opts.Issuer {
		return actorIdentity{}, reject(reasonIssuer)
	}
	if !audienceContains(c.Audience, v.opts.Audience) {
		return actorIdentity{}, reject(reasonAudience)
	}
	now := v.opts.Now()
	expiry, ok := numericDate(c.Expiry)
	if !ok || !now.Before(expiry.Add(jwtClockSkew)) {
		return actorIdentity{}, reject(reasonExpired)
	}
	if c.NotBefore != nil {
		if notBefore, ok := numericDate(c.NotBefore); !ok || now.Add(jwtClockSkew).Before(notBefore) {
			return actorIdentity{}, reject(reasonNotYetValid)
		}
	}
	a := c.Actor
	if len(c.WorkerForActor) != 0 || a == nil || a.Atespace == "" || a.ActorName == "" ||
		c.Subject != "actor/"+a.Atespace+"/"+a.ActorName {
		return actorIdentity{}, reject(reasonSubject)
	}
	if a.ActorUID == "" {
		return actorIdentity{}, reject(reasonActorUID)
	}
	return actorIdentity{
		Subject: c.Subject, Atespace: a.Atespace, ActorName: a.ActorName, ActorUID: a.ActorUID, Expiry: expiry,
	}, nil
}

// verifiedClaims returns the claims of a token with a valid signature. It
// checks none of them.
func (v *actorJWTVerifier) verifiedClaims(ctx context.Context, raw string) (actorClaims, error) {
	parts := strings.Split(raw, ".")
	// The base64 decoder would skip a line break.
	if len(raw) > maxTokenBytes || len(parts) != 3 || strings.ContainsAny(raw, "\r\n") {
		return actorClaims{}, reject(reasonMalformed)
	}
	var h struct {
		Alg  string          `json:"alg"`
		Kid  string          `json:"kid"`
		Crit json.RawMessage `json:"crit"`
	}
	// RFC 7515 refuses a token whose critical extensions are not understood.
	if err := decodeSegment(parts[0], &h); err != nil || len(h.Crit) != 0 {
		return actorClaims{}, reject(reasonMalformed)
	}
	if !v.allowed[h.Alg] {
		return actorClaims{}, reject(reasonAlgorithm)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return actorClaims{}, reject(reasonMalformed)
	}
	key, err := v.key(ctx, h.Kid)
	if err != nil {
		return actorClaims{}, err
	}
	if !slices.Contains(key.algs, h.Alg) {
		return actorClaims{}, reject(reasonAlgorithm)
	}
	if !jwtAlgorithms[h.Alg].verify(key.key, []byte(parts[0]+"."+parts[1]), sig) {
		return actorClaims{}, reject(reasonSignature)
	}
	var c actorClaims
	if err := decodeSegment(parts[1], &c); err != nil {
		return actorClaims{}, reject(reasonMalformed)
	}
	return c, nil
}

func (a jwtAlgorithm) verify(key crypto.PublicKey, input, sig []byte) bool {
	digest := func() []byte {
		h := a.hash.New()
		h.Write(input)
		return h.Sum(nil)
	}
	switch pub := key.(type) {
	case *ecdsa.PublicKey:
		size := (pub.Curve.Params().BitSize + 7) / 8
		if a.kty != "EC" || pub.Curve != a.curve || len(sig) != 2*size {
			return false
		}
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		return ecdsa.Verify(pub, digest(), r, s)
	case *rsa.PublicKey:
		return a.kty == "RSA" && rsa.VerifyPKCS1v15(pub, a.hash, digest(), sig) == nil
	case *mldsa.PublicKey:
		// RFC 9964 signs the input itself, with an empty context.
		return a.kty == "AKP" && pub.Parameters() == a.params && len(sig) == a.params.SignatureSize() &&
			mldsa.Verify(pub, input, sig, nil) == nil
	}
	return false
}

func decodeSegment(segment string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// numericDate reads a JWT NumericDate, up to the year 9999.
func numericDate(seconds *float64) (time.Time, bool) {
	if seconds == nil || *seconds < 0 || *seconds >= 253402300800 {
		return time.Time{}, false
	}
	sec, frac := math.Modf(*seconds)
	return time.Unix(int64(sec), int64(frac*1e9)), true
}

func audienceContains(raw json.RawMessage, want string) bool {
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return slices.Contains(list, want)
	}
	var one string
	return json.Unmarshal(raw, &one) == nil && one == want
}

type jsonWebKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	N   string `json:"n"`
	E   string `json:"e"`
	Pub string `json:"pub"`
}

func (k jsonWebKey) parse() (verificationKey, error) {
	if k.Kid == "" {
		return verificationKey{}, errors.New("no kid")
	}
	if k.Use != "" && k.Use != "sig" {
		return verificationKey{}, errors.New("not a signing key")
	}
	var key crypto.PublicKey
	var err error
	matches := func(a jwtAlgorithm) bool { return a.kty == k.Kty }
	switch k.Kty {
	case "EC":
		// The curve fixes the algorithm.
		var pub *ecdsa.PublicKey
		pub, err = k.parseEC()
		key, matches = pub, func(a jwtAlgorithm) bool { return a.kty == "EC" && a.curve == pub.Curve }
	case "RSA":
		key, err = k.parseRSA()
	case "AKP":
		// The key has no other member that names its parameter set.
		a, ok := jwtAlgorithms[k.Alg]
		if !ok || a.kty != "AKP" {
			return verificationKey{}, errors.New("AKP key without a supported alg")
		}
		var raw []byte
		if raw, err = base64.RawURLEncoding.DecodeString(k.Pub); err == nil {
			key, err = mldsa.NewPublicKey(a.params, raw)
		}
	default:
		return verificationKey{}, fmt.Errorf("unsupported key type %q", k.Kty)
	}
	if err != nil {
		return verificationKey{}, err
	}
	var algs []string
	for name, a := range jwtAlgorithms {
		if matches(a) && (k.Alg == "" || k.Alg == name) {
			algs = append(algs, name)
		}
	}
	if len(algs) == 0 {
		return verificationKey{}, fmt.Errorf("alg %q does not match the key", k.Alg)
	}
	return verificationKey{key: key, algs: algs}, nil
}

func (k jsonWebKey) parseEC() (*ecdsa.PublicKey, error) {
	var curve elliptic.Curve
	switch k.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	default:
		return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
	}
	size := (curve.Params().BitSize + 7) / 8
	x, errX := base64.RawURLEncoding.DecodeString(k.X)
	y, errY := base64.RawURLEncoding.DecodeString(k.Y)
	if errX != nil || errY != nil || len(x) != size || len(y) != size {
		return nil, errors.New("invalid EC coordinates")
	}
	return ecdsa.ParseUncompressedPublicKey(curve, slices.Concat([]byte{4}, x, y))
}

func (k jsonWebKey) parseRSA() (*rsa.PublicKey, error) {
	n, errN := base64.RawURLEncoding.DecodeString(k.N)
	e, errE := base64.RawURLEncoding.DecodeString(k.E)
	if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
		return nil, errors.New("invalid RSA key")
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	if pub.N.BitLen() < minRSABits || pub.E < 3 {
		return nil, errors.New("weak RSA key")
	}
	return pub, nil
}
