# frozen_string_literal: true
require "openssl"
module OpenPasskey
  module RS256
    def self.verify(cose_key_data,auth_data,client_data_json,signature)
      Cose.validate_public_key(cose_key_data)
      key=CborDecoder.decode(cose_key_data)
      raise WebAuthnError.new("unsupported_cose_algorithm") unless key[3]==-257
      der=OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(key[-1],2)),OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(key[-2],2))]).to_der
      public=OpenSSL::PKey::RSA.new(der)
      valid=public.verify("SHA256",signature,auth_data+OpenSSL::Digest::SHA256.digest(client_data_json))
      raise WebAuthnError.new("signature_invalid") unless valid
    rescue OpenSSL::PKey::PKeyError
      raise WebAuthnError.new("signature_invalid")
    end
  end
end
