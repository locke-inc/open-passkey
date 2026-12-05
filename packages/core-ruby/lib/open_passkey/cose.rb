# frozen_string_literal: true

module OpenPasskey
  module Cose
    ALG_ES256 = -7
    ALG_ES384 = -35
    ALG_RS256 = -257
    # Private-use, not assigned by IANA.
    ALG_EXPERIMENTAL_SLHDSA_SHA2_128S = -65537
    ALG_MLDSA65 = -49
    ALG_MLDSA87 = -50
    ALG_EXPERIMENTAL_MLDSA87_ES384 = -65538
    ALG_COMPOSITE_MLDSA65_ES256 = -52

    KTY_EC2 = 2
    KTY_MLDSA = 7
    KTY_COMPOSITE = 9

    def self.validate_registration_key(data, experimental_slh_dsa = false)
      validate_public_key(data, nil, experimental_slh_dsa)
      key = CborDecoder.decode(data)
      expected = if key[3] == -65538
        [0xa3,1,7,3,0x3a,0,1,0,1,0x20,0x59,0x0a,0x81].pack("C*") + key[-1]
      elsif key[3] == -65537
        [0xa3,1,7,3,0x3a,0,1,0,0,0x20,0x58,0x20].pack("C*") + key[-1]
      elsif key[3] == -35
        [0xa5,1,2,3,0x38,0x22,0x20,2,0x21,0x58,0x30].pack("C*") + key[-2] + [0x22,0x58,0x30].pack("C*") + key[-3]
      elsif key[3] == -257
        [0xa4,1,3,3,0x39,1,0,0x20].pack("C*") + canonical_bytes(key[-1]) + [0x21].pack("C*") + canonical_bytes(key[-2])
      elsif key[3] == -50
        [0xa3, 1, 7, 3, 0x38, 0x31, 0x20, 0x59, 0x0a, 0x20].pack("C*") + key[-1]
      elsif key[3] == -49
        [0xa3, 1, 7, 3, 0x38, 0x30, 0x20, 0x59, 7, 0xa0].pack("C*") + key[-1]
      else
        [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20].pack("C*") + key[-2] + [0x22, 0x58, 0x20].pack("C*") + key[-3]
      end
      raise WebAuthnError.new("unsupported_cose_algorithm") unless data == expected
    end

    # Legacy selectors must come from audited server-side credential provenance.
    def self.validate_public_key(data, legacy_credential_format = nil, experimental_slh_dsa = false)
      key = CborDecoder.decode(data)
      kty, alg, pub = key[1], key[3], key[-1]
      if legacy_credential_format
        profile = { "open-passkey-mldsa65-v0" => [8, -49, 1952],
                    "open-passkey-composite-v0" => [9, -52, 2017] }[legacy_credential_format]
        valid = profile && [kty, alg] == profile[0, 2] && pub.is_a?(String) && pub.bytesize == profile[2] && !key.key?(-2)
      elsif [kty, alg] == [7, -65538]
        valid=pub.is_a?(String) && pub.bytesize==2689 && pub.getbyte(2592)==4 && !key.key?(-2)
        if valid
          begin
            ES384.raw_to_pkey(pub.byteslice(2593,48),pub.byteslice(2641,48))
          rescue OpenSSL::OpenSSLError
            valid=false
          end
        end
      elsif experimental_slh_dsa && [kty, alg] == [7, -65537]
        valid = pub.is_a?(String) && pub.bytesize == 32 && !key.key?(-2)
      elsif [kty, alg, pub] == [2, -35, 2]
        valid = [-2,-3].all? { |label| key[label].is_a?(String) && key[label].bytesize == 48 } && !key.key?(-4)
        if valid
          begin
            ES384.raw_to_pkey(key[-2],key[-3])
          rescue OpenSSL::OpenSSLError
            valid = false
          end
        end
      elsif [kty, alg] == [3, -257]
        n, e = key[-1], key[-2]
        valid = n.is_a?(String) && e.is_a?(String) && (256..1024).cover?(n.bytesize) && (1..4).cover?(e.bytesize) && n.getbyte(0) != 0 && e.getbyte(0) != 0 && key.keys.none? { |label| label.is_a?(Integer) && label <= -3 }
        if valid
          modulus = OpenSSL::BN.new(n,2).to_i; exponent = OpenSSL::BN.new(e,2).to_i
          valid = (2048..8192).cover?(modulus.bit_length) && modulus.odd? && (3..2147483647).cover?(exponent) && exponent.odd?
        end
      elsif [kty, alg] == [7, -50]
        valid = pub.is_a?(String) && pub.bytesize == MLDSA87_PUB_KEY_SIZE && !key.key?(-2)
      elsif [kty, alg] == [7, -49]
        valid = pub.is_a?(String) && pub.bytesize == 1952 && !key.key?(-2)
      elsif [kty, alg, key[-1]] == [2, -7, 1]
        valid = [-2, -3].all? { |label| key[label].is_a?(String) && key[label].bytesize == 32 } && !key.key?(-4)
        if valid
          begin
            point = OpenSSL::PKey::EC::Point.new(OpenSSL::PKey::EC::Group.new("prime256v1"), OpenSSL::BN.new("\x04".b + key[-2] + key[-3], 2))
            valid = point.on_curve?
          rescue OpenSSL::OpenSSLError
            valid = false
          end
        end
      end
      raise WebAuthnError.new("unsupported_cose_algorithm") unless valid
    end

    def self.canonical_bytes(bytes)
      n = bytes.bytesize
      (n < 24 ? [0x40+n].pack("C") : (n <= 255 ? [0x58,n].pack("CC") : [0x59,n].pack("Cn"))) + bytes
    end
    MLDSA_PUB_KEY_SIZE = 1952
    MLDSA87_PUB_KEY_SIZE = 2592
    ECDSA_UNCOMPRESSED_SIZE = 65
  end
end
