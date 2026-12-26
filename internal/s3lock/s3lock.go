// Package s3lock is a minimal S3 client for the V1 audit bucket (C4 §1.2):
// presigned one-time uploads with If-None-Match and the exact Content-Length
// signed in, server-side promotion to a GOVERNANCE-locked version, downloads
// pinned to a versionId, bypass deletes, and a liveness probe. It signs AWS
// Signature Version 4 itself (path-style addressing) so that Nexus carries no
// AWS SDK; it was checked against SeaweedFS 4.57.
package s3lock

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	algorithm       = "AWS4-HMAC-SHA256"
	service         = "s3"
	unsignedPayload = "UNSIGNED-PAYLOAD"
	amzDateFormat   = "20060102T150405Z"
	dateFormat      = "20060102"
	// LockMode is the object lock every locked version gets.
	LockMode = "GOVERNANCE"
)

// Credentials is one S3 identity.
type Credentials struct {
	AccessKey string
	SecretKey string
}

// Client talks to one data center's S3 gateway.
type Client struct {
	// Endpoint is scheme://host[:port] with no path: where this process
	// reaches the gateway.
	Endpoint string
	// PresignEndpoint is scheme://host[:port] with no path that the presigned
	// addresses (uploads by Workers, downloads by Verifiers) name: the
	// gateway's public address, typically a TLS reverse proxy that forwards
	// the path and the Host header unchanged to Endpoint (SigV4 signs the
	// host). Empty: Endpoint.
	PresignEndpoint string
	Region          string
	Bucket          string
	// Admin is the storage-admin identity (Write on locked/, Bypass).
	Admin Credentials
	// Uploader is the identity presigned uploads are signed with (Write on
	// staging/ only). Downloader is the identity presigned downloads are
	// signed with (Read on locked/ only).
	Uploader, Downloader Credentials
	HTTP                 *http.Client
	Now                  func() time.Time
}

// Error is a non-2xx S3 answer.
type Error struct {
	Status int
	Code   string
}

func (e *Error) Error() string { return fmt.Sprintf("s3: HTTP %d %s", e.Status, e.Code) }

// IsStatus reports whether err is an S3 answer with the given status.
func IsStatus(err error, status int) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == status
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *Client) httpClient() *http.Client {
	h := http.Client{Timeout: 30 * time.Second}
	if c.HTTP != nil {
		h = *c.HTTP
	}
	// A signed request is only for Endpoint. Following a redirect would let the storage send this
	// process to an address of its choice, such as a port on this machine.
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &h
}

// maxVersionIDLen bounds the version id a storage may return. S3 documents at most 1024 bytes.
const maxVersionIDLen = 1024

// answeredVersion returns the version id of an answer, or "" when there is none. The id goes into the
// signed material receipt, and the Worker must be able to submit that receipt itself. The chain
// charges gas for every transaction byte, so an oversized id would make the receipt unusable.
func answeredVersion(resp *http.Response) (string, error) {
	v := resp.Header.Get("x-amz-version-id")
	if len(v) > maxVersionIDLen {
		return "", fmt.Errorf("s3: x-amz-version-id has %d bytes, more than %d", len(v), maxVersionIDLen)
	}
	for i := 0; i < len(v); i++ {
		if v[i] <= ' ' || v[i] > '~' {
			return "", errors.New("s3: x-amz-version-id is not visible ASCII")
		}
	}
	return v, nil
}

func (c *Client) host() (string, error) { return endpointHost(c.Endpoint) }

func endpointHost(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("s3: bad endpoint %q", endpoint)
	}
	return u.Host, nil
}

// presignBase is the endpoint the presigned addresses name.
func (c *Client) presignBase() string {
	if c.PresignEndpoint != "" {
		return c.PresignEndpoint
	}
	return c.Endpoint
}

// uriEncode encodes one path or query component the way SigV4 requires.
func uriEncode(s string, keepSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch >= 'A' && ch <= 'Z', ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9', ch == '-', ch == '_', ch == '.', ch == '~':
			b.WriteByte(ch)
		case ch == '/' && keepSlash:
			b.WriteByte(ch)
		default:
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}

func (c *Client) objectPath(key string) string {
	return "/" + uriEncode(c.Bucket, false) + "/" + uriEncode(key, true)
}

func canonicalQuery(q map[string]string) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, uriEncode(k, false)+"="+uriEncode(q[k], false))
	}
	return strings.Join(parts, "&")
}

func hmacSHA256(key []byte, msg string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}

func (c *Client) signingKey(secret string, day string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), day)
	k = hmacSHA256(k, c.Region)
	k = hmacSHA256(k, service)
	return hmacSHA256(k, "aws4_request")
}

func canonicalHeaders(h map[string]string) (string, string) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + ":" + strings.TrimSpace(h[k]) + "\n")
	}
	return b.String(), strings.Join(keys, ";")
}

func (c *Client) signature(creds Credentials, method, path, query, headers, signed, payload string, at time.Time) (string, string) {
	scope := at.Format(dateFormat) + "/" + c.Region + "/" + service + "/aws4_request"
	canonical := method + "\n" + path + "\n" + query + "\n" + headers + "\n" + signed + "\n" + payload
	digest := sha256.Sum256([]byte(canonical))
	toSign := algorithm + "\n" + at.Format(amzDateFormat) + "\n" + scope + "\n" + hex.EncodeToString(digest[:])
	return hex.EncodeToString(hmacSHA256(c.signingKey(creds.SecretKey, at.Format(dateFormat)), toSign)), scope
}

// Presign returns a presigned URL. boundHeaders are signed and must be sent
// exactly by the caller; extraQuery (e.g. versionId) is signed into the query.
func (c *Client) Presign(creds Credentials, method, key string, ttl time.Duration, extraQuery, boundHeaders map[string]string) (string, error) {
	base := c.presignBase()
	host, err := endpointHost(base)
	if err != nil {
		return "", err
	}
	if ttl <= 0 || ttl > 7*24*time.Hour {
		return "", fmt.Errorf("s3: presign ttl %v out of range", ttl)
	}
	at := c.now()
	headers := map[string]string{"host": host}
	for k, v := range boundHeaders {
		headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	canonHeaders, signed := canonicalHeaders(headers)
	q := map[string]string{}
	for k, v := range extraQuery {
		q[k] = v
	}
	scope := at.Format(dateFormat) + "/" + c.Region + "/" + service + "/aws4_request"
	q["X-Amz-Algorithm"] = algorithm
	q["X-Amz-Credential"] = creds.AccessKey + "/" + scope
	q["X-Amz-Date"] = at.Format(amzDateFormat)
	q["X-Amz-Expires"] = strconv.FormatInt(int64(ttl/time.Second), 10)
	q["X-Amz-SignedHeaders"] = signed
	query := canonicalQuery(q)
	path := c.objectPath(key)
	sig, _ := c.signature(creds, method, path, query, canonHeaders, signed, unsignedPayload, at)
	return base + path + "?" + query + "&X-Amz-Signature=" + sig, nil
}

// do sends a header-signed request with the admin identity.
func (c *Client) do(ctx context.Context, method, key string, query map[string]string, body []byte, extra map[string]string) (*http.Response, error) {
	host, err := c.host()
	if err != nil {
		return nil, err
	}
	at := c.now()
	payload := sha256.Sum256(body)
	payloadHex := hex.EncodeToString(payload[:])
	headers := map[string]string{"host": host, "x-amz-date": at.Format(amzDateFormat), "x-amz-content-sha256": payloadHex}
	for k, v := range extra {
		headers[strings.ToLower(k)] = v
	}
	canonHeaders, signed := canonicalHeaders(headers)
	q := canonicalQuery(query)
	path := c.objectPath(key)
	if key == "" {
		path = "/" + uriEncode(c.Bucket, false)
	}
	sig, scope := c.signature(c.Admin, method, path, q, canonHeaders, signed, payloadHex, at)
	target := c.Endpoint + path
	if q != "" {
		target += "?" + q
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body == nil {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	for k, v := range headers {
		if k != "host" {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s", algorithm, c.Admin.AccessKey, scope, signed, sig))
	return c.httpClient().Do(req)
}

func responseError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var parsed struct {
		Code string `xml:"Code"`
	}
	_ = xml.Unmarshal(body, &parsed)
	return &Error{Status: resp.StatusCode, Code: parsed.Code}
}

// CreateLockedBucket creates the bucket with object lock enabled (setup and
// tests; production buckets are created by the operator).
func (c *Client) CreateLockedBucket(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodPut, "", nil, nil, map[string]string{"x-amz-bucket-object-lock-enabled": "true"})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return responseError(resp)
	}
	return nil
}

// PresignUpload is the one-time upload address: If-None-Match: * and the exact
// Content-Length are signed headers, so the object cannot be written twice
// and cannot have another length.
func (c *Client) PresignUpload(key string, size uint64, ttl time.Duration) (string, map[string]string, error) {
	headers := map[string]string{"If-None-Match": "*", "Content-Length": strconv.FormatUint(size, 10)}
	u, err := c.Presign(c.Uploader, http.MethodPut, key, ttl, nil, headers)
	return u, headers, err
}

// PresignDownload is a read-only address of one version: versionId is in the
// signed query, so changing it breaks the signature.
func (c *Client) PresignDownload(key, versionID string, ttl time.Duration) (string, error) {
	if versionID == "" {
		return "", errors.New("s3: a download must be pinned to a versionId")
	}
	return c.Presign(c.Downloader, http.MethodGet, key, ttl, map[string]string{"versionId": versionID}, nil)
}

// LockCopy copies srcKey@srcVersion to dstKey under a GOVERNANCE lock until
// retainUntil and returns the new version id.
func (c *Client) LockCopy(ctx context.Context, srcKey, srcVersion, dstKey string, retainUntil time.Time) (string, error) {
	source := "/" + c.Bucket + "/" + srcKey
	if srcVersion != "" {
		source += "?versionId=" + srcVersion
	}
	resp, err := c.do(ctx, http.MethodPut, dstKey, nil, nil, map[string]string{
		"x-amz-copy-source":                   source,
		"If-None-Match":                       "*",
		"x-amz-object-lock-mode":              LockMode,
		"x-amz-object-lock-retain-until-date": retainUntil.UTC().Format("2006-01-02T15:04:05Z"),
	})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", responseError(resp)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	version, err := answeredVersion(resp)
	if err != nil {
		return "", err
	}
	if version == "" {
		return "", errors.New("s3: copy returned no x-amz-version-id")
	}
	return version, nil
}

// Head returns the version id and size of key (latest, or the given version).
func (c *Client) Head(ctx context.Context, key, versionID string) (string, uint64, error) {
	var q map[string]string
	if versionID != "" {
		q = map[string]string{"versionId": versionID}
	}
	resp, err := c.do(ctx, http.MethodHead, key, q, nil, nil)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", 0, &Error{Status: resp.StatusCode}
	}
	version, err := answeredVersion(resp)
	if err != nil {
		return "", 0, err
	}
	size, _ := strconv.ParseUint(resp.Header.Get("Content-Length"), 10, 64)
	return version, size, nil
}

// GetVersion reads one version with the admin identity, refusing more than
// maxBytes.
func (c *Client) GetVersion(ctx context.Context, key, versionID string, maxBytes uint64) ([]byte, error) {
	if versionID == "" {
		return nil, errors.New("s3: a read must be pinned to a versionId")
	}
	resp, err := c.do(ctx, http.MethodGet, key, map[string]string{"versionId": versionID}, nil, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, responseError(resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(body)) > maxBytes {
		return nil, fmt.Errorf("s3: object exceeds %d bytes", maxBytes)
	}
	return body, nil
}

// GetVersionRange reads the first n bytes of one version.
func (c *Client) GetVersionRange(ctx context.Context, key, versionID string, n uint64) ([]byte, error) {
	if versionID == "" || n == 0 {
		return nil, errors.New("s3: a ranged read needs a versionId and a length")
	}
	resp, err := c.do(ctx, http.MethodGet, key, map[string]string{"versionId": versionID}, nil, map[string]string{"range": fmt.Sprintf("bytes=0-%d", n-1)})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, responseError(resp)
	}
	return io.ReadAll(io.LimitReader(resp.Body, int64(n)))
}

// GetVersionSlice reads bytes [off, off+n) of one version (package B: the
// download proxy streams a locked object in slices, each its own request).
func (c *Client) GetVersionSlice(ctx context.Context, key, versionID string, off, n uint64) ([]byte, error) {
	if versionID == "" || n == 0 {
		return nil, errors.New("s3: a ranged read needs a versionId and a length")
	}
	resp, err := c.do(ctx, http.MethodGet, key, map[string]string{"versionId": versionID}, nil,
		map[string]string{"range": fmt.Sprintf("bytes=%d-%d", off, off+n-1)})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, responseError(resp)
	}
	// A gateway that ignores Range answers 200 with the whole object; only a
	// 206 naming exactly this range is these bytes (package B round-02 N4).
	if resp.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("s3: ranged read answered %d, not 206", resp.StatusCode)
	}
	var from, to uint64
	if _, err := fmt.Sscanf(resp.Header.Get("Content-Range"), "bytes %d-%d/", &from, &to); err != nil || from != off || to != off+n-1 {
		return nil, fmt.Errorf("s3: ranged read returned Content-Range %q, not bytes %d-%d", resp.Header.Get("Content-Range"), off, off+n-1)
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, int64(n)))
	if err == nil && uint64(len(out)) != n {
		err = fmt.Errorf("s3: ranged read returned %d of %d bytes", len(out), n)
	}
	return out, err
}

// DeleteVersion deletes one version. bypass adds
// x-amz-bypass-governance-retention (storage-admin only).
func (c *Client) DeleteVersion(ctx context.Context, key, versionID string, bypass bool) error {
	if versionID == "" {
		return errors.New("s3: a delete must name a versionId")
	}
	var extra map[string]string
	if bypass {
		extra = map[string]string{"x-amz-bypass-governance-retention": "true"}
	}
	resp, err := c.do(ctx, http.MethodDelete, key, map[string]string{"versionId": versionID}, nil, extra)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return responseError(resp)
	}
	return nil
}

// Probe writes, reads back and deletes one small object version under
// probe/ within the deadline (no version is left behind).
func (c *Client) Probe(ctx context.Context, deadline time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	version, err := c.Put(ctx, "probe/health", []byte("ok"), nil)
	if err != nil {
		return err
	}
	if version == "" {
		return errors.New("s3: probe write returned no version")
	}
	if _, err := c.GetVersion(ctx, "probe/health", version, 16); err != nil {
		return err
	}
	return c.DeleteVersion(ctx, "probe/health", version, false)
}

// CheckPresignKeys uses the uploader, and with download the downloader, the way Workers and
// Verifiers use the addresses signed with them: one upload under staging/ and one download of a
// pinned version under locked/, both below prefix, which must be a fresh name. The objects are deleted with the admin
// identity. RefusedKey tells whether an error means that the service refused a key pair.
func (c *Client) CheckPresignKeys(ctx context.Context, prefix string, download bool, deadline time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	body := []byte("ok")
	staging, locked := "staging/"+prefix+"/check", "locked/"+prefix+"/check"
	upload, headers, err := c.PresignUpload(staging, uint64(len(body)), time.Minute)
	if err != nil {
		return &presignKeyError{"uploader", err}
	}
	version, err := c.usePresigned(ctx, http.MethodPut, upload, body, headers)
	if err != nil {
		return &presignKeyError{"uploader", err}
	}
	if err := c.DeleteVersion(ctx, staging, version, false); err != nil {
		return fmt.Errorf("delete the uploaded check object: %v", err)
	}
	if !download {
		return nil
	}
	if version, err = c.Put(ctx, locked, body, nil); err != nil {
		return fmt.Errorf("write the check object to download: %v", err)
	}
	address, err := c.PresignDownload(locked, version, time.Minute)
	if err == nil {
		_, err = c.usePresigned(ctx, http.MethodGet, address, nil, nil)
	}
	if err != nil {
		err = &presignKeyError{"downloader", err}
	}
	if derr := c.DeleteVersion(ctx, locked, version, true); derr != nil && err == nil {
		err = fmt.Errorf("delete the downloaded check object: %v", derr)
	}
	return err
}

// presignKeyError is a failed request signed with the presigning key pair name.
type presignKeyError struct {
	name string
	err  error
}

func (e *presignKeyError) Error() string { return e.name + ": " + e.err.Error() }
func (e *presignKeyError) Unwrap() error { return e.err }

// RefusedKey names the key pair, "uploader" or "downloader", that the service refused according to a
// CheckPresignKeys error, or "" when the error says nothing about the keys.
func RefusedKey(err error) string {
	if IsStatus(err, http.StatusForbidden) || IsStatus(err, http.StatusUnauthorized) {
		return PresignKey(err)
	}
	return ""
}

// PresignKey names the key pair that signed the failed request of a CheckPresignKeys error, or "".
func PresignKey(err error) string {
	var e *presignKeyError
	if errors.As(err, &e) {
		return e.name
	}
	return ""
}

// usePresigned sends one request to a presigned address and returns the version id it answers.
func (c *Client) usePresigned(ctx context.Context, method, address string, body []byte, headers map[string]string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	if len(body) == 0 {
		req.Body = http.NoBody
	}
	for k, v := range headers {
		if !strings.EqualFold(k, "Content-Length") { // net/http sends it from the body
			req.Header.Set(k, v)
		}
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", responseError(resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return answeredVersion(resp)
}

// Put writes an object with the admin identity (tests and probe only).
func (c *Client) Put(ctx context.Context, key string, body []byte, extra map[string]string) (string, error) {
	resp, err := c.do(ctx, http.MethodPut, key, nil, body, extra)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", responseError(resp)
	}
	return answeredVersion(resp)
}
