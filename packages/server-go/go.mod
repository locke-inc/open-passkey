module github.com/locke-inc/open-passkey/packages/server-go

go 1.25.0

require github.com/locke-inc/open-passkey/packages/core-go v0.0.1

replace github.com/locke-inc/open-passkey/packages/core-go => ../core-go

require (
	github.com/cloudflare/circl v1.6.3 // indirect
	github.com/fxamacker/cbor/v2 v2.9.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
)
