# frozen_string_literal: true

module OpenPasskey
  module Cose
    ALG_ES256 = -7
    ALG_MLDSA65 = -49
    ALG_MLDSA87 = -50
    ALG_COMPOSITE_MLDSA65_ES256 = -52

    KTY_EC2 = 2
    KTY_MLDSA = 7
    KTY_COMPOSITE = 9

    def self.validate_registration_key(data)
      validate_public_key(data)
      key = CborDecoder.decode(data)
      expected = if key[3] == -50
        [0xa3, 1, 7, 3, 0x38, 0x31, 0x20, 0x59, 0x0a, 0x20].pack("C*") + key[-1]
      elsif key[3] == -49
        [0xa3, 1, 7, 3, 0x38, 0x30, 0x20, 0x59, 7, 0xa0].pack("C*") + key[-1]
      else
        [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20].pack("C*") + key[-2] + [0x22, 0x58, 0x20].pack("C*") + key[-3]
      end
      raise WebAuthnError.new("unsupported_cose_algorithm") unless data == expected
    end

    # Legacy selectors must come from audited server-side credential provenance.
    def self.validate_public_key(data, legacy_credential_format = nil)
      key = CborDecoder.decode(data)
      kty, alg, pub = key[1], key[3], key[-1]
      if legacy_credential_format
        profile = { "open-passkey-mldsa65-v0" => [8, -49, 1952],
                    "open-passkey-composite-v0" => [9, -52, 2017] }[legacy_credential_format]
        valid = profile && [kty, alg] == profile[0, 2] && pub.is_a?(String) && pub.bytesize == profile[2] && !key.key?(-2)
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

    MLDSA_PUB_KEY_SIZE = 1952
    MLDSA87_PUB_KEY_SIZE = 2592
    ECDSA_UNCOMPRESSED_SIZE = 65
  end
end
