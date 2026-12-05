package webauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"math/big"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const composite87Label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"

func decodeMLDSA87ES384PublicKey(data []byte) (*mldsa87.PublicKey, *ecdsa.PublicKey, error) {
	var key coseCompositeKey
	var fields map[int]any
	if cborDecMode.Unmarshal(data, &key) != nil || cborDecMode.Unmarshal(data, &fields) != nil || key.Kty != KtyMLDSA || key.Alg != AlgExperimentalMLDSA87ES384 || len(key.Pub) != 2689 || key.Pub[2592] != 4 {
		return nil, nil, ErrUnsupportedAlg
	}
	if _, private := fields[-2]; private {
		return nil, nil, ErrUnsupportedAlg
	}
	var pq mldsa87.PublicKey
	if pq.UnmarshalBinary(key.Pub[:2592]) != nil {
		return nil, nil, ErrUnsupportedAlg
	}
	x, y := elliptic.Unmarshal(elliptic.P384(), key.Pub[2592:])
	if x == nil || y == nil {
		return nil, nil, ErrUnsupportedAlg
	}
	return &pq, &ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y}, nil
}

func verifySignatureMLDSA87ES384(cose, authData, clientDataJSON, signature []byte) error {
	pq, ec, err := decodeMLDSA87ES384PublicKey(cose)
	if err != nil {
		return err
	}
	if len(signature) < 4627+8 || len(signature) > 4627+104 {
		return ErrSignatureInvalid
	}
	clientHash := sha256.Sum256(clientDataJSON)
	message := append(append([]byte{}, authData...), clientHash[:]...)
	prehash := sha512.Sum512(message)
	representative := append([]byte("CompositeAlgorithmSignatures2025"+composite87Label+"\x00"), prehash[:]...)
	// ML-DSA uses the fixed composite label as its own FIPS204 context.
	if !mldsa87.Verify(pq, representative, []byte(composite87Label), signature[:4627]) {
		return ErrSignatureInvalid
	}
	digest := sha512.Sum384(representative)
	if !strictCompositeDER(signature[4627:], ec.Curve.Params().N) || !ecdsa.VerifyASN1(ec, digest[:], signature[4627:]) {
		return ErrSignatureInvalid
	}
	return nil
}

// Require a single minimally encoded positive DER sequence, with in-range scalars.
func strictCompositeDER(sig []byte, order *big.Int) bool {
	if len(sig) < 8 || sig[0] != 0x30 || int(sig[1]) != len(sig)-2 || sig[1] >= 128 {
		return false
	}
	offset := 2
	for i := 0; i < 2; i++ {
		if offset+2 > len(sig) || sig[offset] != 2 {
			return false
		}
		n := int(sig[offset+1])
		offset += 2
		if n < 1 || n > 49 || offset+n > len(sig) || sig[offset]&128 != 0 || (n > 1 && sig[offset] == 0 && sig[offset+1]&128 == 0) {
			return false
		}
		scalar := new(big.Int).SetBytes(sig[offset : offset+n])
		if scalar.Sign() <= 0 || scalar.Cmp(order) >= 0 {
			return false
		}
		offset += n
	}
	return offset == len(sig)
}
