# frozen_string_literal: true
module OpenPasskey
 module Composite87
  def self.verify(cose,auth_data,client_data,signature)
   raise WebAuthnError.new("signature_invalid") unless (4635..4731).cover?(signature.bytesize)
   pub=CborDecoder.decode(cose)[-1];label="COMPSIG-MLDSA87-ECDSA-P384-SHA512".b
   rep="CompositeAlgorithmSignatures2025".b+label+"\x00".b+OpenSSL::Digest::SHA512.digest(auth_data+OpenSSL::Digest::SHA256.digest(client_data))
   MLDSA87.verify_raw(pub.byteslice(0,2592),rep,signature.byteslice(0,4627),label)
   key=ES384.raw_to_pkey(pub.byteslice(2593,48),pub.byteslice(2641,48))
   raise WebAuthnError.new("signature_invalid") unless key.verify(OpenSSL::Digest::SHA384.new,signature.byteslice(4627..),rep)
  rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error
   raise WebAuthnError.new("signature_invalid")
  end
 end
end
