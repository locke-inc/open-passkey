# frozen_string_literal: true

module OpenPasskey
  module Signature
    class << self
      def verify(cose_key_data, auth_data, client_data_json, signature, legacy_credential_format = nil, experimental_slh_dsa = false)
        Cose.validate_public_key(cose_key_data, legacy_credential_format, experimental_slh_dsa)
        alg = identify_algorithm(cose_key_data)

        case alg
        when -65538
          Composite87.verify(cose_key_data, auth_data, client_data_json, signature)
        when Cose::ALG_ES256
          ES256.verify(cose_key_data, auth_data, client_data_json, signature)
        when Cose::ALG_ES384
          ES384.verify(cose_key_data, auth_data, client_data_json, signature)
        when Cose::ALG_RS256
          RS256.verify(cose_key_data, auth_data, client_data_json, signature)
        when Cose::ALG_EXPERIMENTAL_SLHDSA_SHA2_128S
          SLHDSA.verify(cose_key_data, auth_data, client_data_json, signature)
        when Cose::ALG_MLDSA65
          MLDSA65.verify(cose_key_data, auth_data, client_data_json, signature, legacy_credential_format == "open-passkey-mldsa65-v0")
        when Cose::ALG_MLDSA87
          MLDSA87.verify(cose_key_data, auth_data, client_data_json, signature)
        when Cose::ALG_COMPOSITE_MLDSA65_ES256
          Composite.verify(cose_key_data, auth_data, client_data_json, signature)
        else
          raise WebAuthnError.new("unsupported_cose_algorithm")
        end
      end

      private

      def identify_algorithm(data)
        map = CborDecoder.decode(data)
        alg = map[3]
        raise WebAuthnError.new("unsupported_cose_algorithm") unless alg
        alg
      end
    end
  end
end
