// Package sdkauthtest signs SDKRequestEnvelopeV2 requests the way a user wallet does, for tests
// of the off-chain HTTP reads that carry a Trueopen-Request-Auth header. It is test support only.
package sdkauthtest

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"sync/atomic"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/eip712"
	"github.com/TrueOpen/nexus/internal/sdkauth"
	"github.com/TrueOpen/nexus/internal/signer"
)

// User is a wallet: a secp256k1 key and its Bech32 account address.
type User struct {
	priv    *secp256k1.PrivateKey
	Address string
	RawAddr [20]byte
	PubKey  []byte // 33-byte compressed
}

// NewUser derives a deterministic wallet from a one-byte seed.
func NewUser(seed byte, prefix string) User {
	priv := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{seed}, 32))
	pub := priv.PubKey().SerializeCompressed()
	uncompressed := priv.PubKey().SerializeUncompressed()
	sum := eip712.Keccak256(uncompressed[1:])
	var rawAddr [20]byte
	copy(rawAddr[:], sum[12:])
	addr, err := signer.AddressFromPubKey(prefix, pub)
	if err != nil {
		panic(err)
	}
	return User{priv: priv, Address: addr, RawAddr: rawAddr, PubKey: pub}
}

var nonceCounter atomic.Uint64

// SignHTTPRequestAuth returns the Trueopen-Request-Auth header value for one call of method on
// (sessionHex, taskHex) with body digest body, signed by the wallet (no session grant), expiring
// at expiryMS (Unix milliseconds). Every call uses a fresh request nonce.
func (u User) SignHTTPRequestAuth(chainID, method, sessionHex, taskHex string, body [32]byte, expiryMS int64) (string, error) {
	var nonce [32]byte
	n := nonceCounter.Add(1)
	for i := 0; i < 8; i++ {
		nonce[31-i] = byte(n >> (8 * i))
	}
	copy(nonce[:20], u.Address)
	env := &sdkauth.Envelope{
		RequestDomain:      sdkauth.RequestDomain,
		ChainID:            chainID,
		Method:             method,
		Endpoint:           sdkauth.EndpointPrefix + method,
		SessionID:          sessionHex,
		TaskID:             taskHex,
		RequestNonce:       nonce[:],
		ExpiryHeightOrTime: expiryMS,
		BodyDigest:         body[:],
		SignerAddress:      u.Address,
		SignatureChainID:   1,
	}
	digest, err := sdkauth.RequestDigest(env, body, [32]byte{})
	if err != nil {
		return "", fmt.Errorf("request digest: %w", err)
	}
	compact := ecdsa.SignCompact(u.priv, digest[:], false) // [V R S], V = 27 + recovery id
	sig := append(append([]byte{}, compact[1:]...), compact[0])
	return dispatch.EncodeRequestAuthHeader(dispatch.SDKHTTPRequestAuthV1{
		RequestDomain:      env.RequestDomain,
		ChainID:            env.ChainID,
		Method:             env.Method,
		Endpoint:           env.Endpoint,
		SessionID:          env.SessionID,
		TaskID:             env.TaskID,
		RequestNonceHex:    hex.EncodeToString(env.RequestNonce),
		ExpiryHeightOrTime: env.ExpiryHeightOrTime,
		BodyDigestHex:      hex.EncodeToString(env.BodyDigest),
		SignerAddress:      env.SignerAddress,
		SignatureHex:       hex.EncodeToString(sig),
		SignatureChainID:   env.SignatureChainID,
	})
}

// SignHTTPRequestAuthWithGrant signs a SessionGrantV1 with u's wallet for sessionKey, then signs
// the HTTP request envelope with sessionKey under that grant.
func (u User) SignHTTPRequestAuthWithGrant(
	chainID, method, sessionHex, taskHex string,
	body [32]byte,
	expiryMS int64,
	sessionKey User,
	grantExpiryHeight uint64,
) (string, error) {
	var nonce, grantNonce [32]byte
	n := nonceCounter.Add(1)
	for i := 0; i < 8; i++ {
		nonce[31-i] = byte(n >> (8 * i))
		grantNonce[31-i] = byte((n + 0x1000) >> (8 * i))
	}
	copy(nonce[:20], u.Address)
	grant := &sdkauth.SessionGrant{
		ChainID:          chainID,
		User:             u.Address,
		SessionKey:       sessionKey.RawAddr[:],
		ExpiryHeight:     grantExpiryHeight,
		GrantNonce:       grantNonce[:],
		SignatureChainID: 1,
	}
	grantDigest, err := sdkauth.SessionGrantDigest(grant)
	if err != nil {
		return "", fmt.Errorf("grant digest: %w", err)
	}
	grantCompact := ecdsa.SignCompact(u.priv, grantDigest[:], false)
	grant.UserSignature = append(append([]byte{}, grantCompact[1:]...), grantCompact[0])
	grantHash, err := sdkauth.SessionGrantHash(grant)
	if err != nil {
		return "", fmt.Errorf("grant hash: %w", err)
	}
	env := &sdkauth.Envelope{
		RequestDomain:      sdkauth.RequestDomain,
		ChainID:            chainID,
		Method:             method,
		Endpoint:           sdkauth.EndpointPrefix + method,
		SessionID:          sessionHex,
		TaskID:             taskHex,
		RequestNonce:       nonce[:],
		ExpiryHeightOrTime: expiryMS,
		BodyDigest:         body[:],
		SignerAddress:      u.Address,
		SessionGrant:       grant,
		SignatureChainID:   1,
	}
	reqDigest, err := sdkauth.RequestDigest(env, body, grantHash)
	if err != nil {
		return "", fmt.Errorf("request digest: %w", err)
	}
	reqCompact := ecdsa.SignCompact(sessionKey.priv, reqDigest[:], false)
	reqSig := append(append([]byte{}, reqCompact[1:]...), reqCompact[0])
	return dispatch.EncodeRequestAuthHeader(dispatch.SDKHTTPRequestAuthV1{
		RequestDomain:      env.RequestDomain,
		ChainID:            env.ChainID,
		Method:             env.Method,
		Endpoint:           env.Endpoint,
		SessionID:          env.SessionID,
		TaskID:             env.TaskID,
		RequestNonceHex:    hex.EncodeToString(env.RequestNonce),
		ExpiryHeightOrTime: env.ExpiryHeightOrTime,
		BodyDigestHex:      hex.EncodeToString(env.BodyDigest),
		SignerAddress:      env.SignerAddress,
		SignatureHex:       hex.EncodeToString(reqSig),
		SignatureChainID:   env.SignatureChainID,
		SessionGrant: &dispatch.SDKHTTPSessionGrantV1{
			ChainID:          grant.ChainID,
			User:             grant.User,
			SessionKeyHex:    hex.EncodeToString(grant.SessionKey),
			ExpiryHeight:     grant.ExpiryHeight,
			GrantNonceHex:    hex.EncodeToString(grant.GrantNonce),
			UserSignatureHex: hex.EncodeToString(grant.UserSignature),
			SignatureChainID: grant.SignatureChainID,
		},
	})
}

// Chain is an sdkauth.Chain over a fixed height and a fixed set of account keys.
type Chain struct {
	Height uint64
	Keys   map[string][]byte
}

func (c Chain) CurrentHeight(context.Context) (uint64, error) { return c.Height, nil }

func (c Chain) AccountPubKey(_ context.Context, address string) ([]byte, error) {
	if k, ok := c.Keys[address]; ok {
		return k, nil
	}
	return nil, sdkauth.ErrNoAccountKey
}
