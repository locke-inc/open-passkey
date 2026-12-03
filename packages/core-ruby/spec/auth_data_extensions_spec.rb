# frozen_string_literal: true
require "json"
require "spec_helper"

RSpec.describe "Signed authenticator extensions" do
  vector = JSON.parse(File.read(File.expand_path("../../../spec/vectors/registration.json", __dir__)))["vectors"][0]
  key = OpenPasskey::Base64Url.decode(vector["expected"]["publicKeyCose"])
  prefix = OpenSSL::Digest::SHA256.digest("example.com") + "\xc1\0\0\0\0".b + ("\0" * 16).b + "\0\1\1".b

  it "registers with a canonical key followed by a signed extensions map" do
    auth = prefix + key + "\xa1\x6bhmac-secret\xf5".b
    expect(OpenPasskey::AuthData.parse(auth, true).credential_key).to eq(key)
    att = "\xa3\x63fmt\x64none\x68authData\x58".b + [auth.bytesize].pack("C") + auth + "\x67attStmt\xa0".b
    input = vector["input"]
    result = OpenPasskey::WebAuthn.verify_registration(
      rp_id: input["rpId"], expected_challenge: input["expectedChallenge"], expected_origin: input["expectedOrigin"],
      client_data_json: input["credential"]["response"]["clientDataJSON"], attestation_object: OpenPasskey::Base64Url.encode(att)
    )
    expect(result.public_key_cose).to eq(OpenPasskey::Base64Url.encode(key))
  end

  ["".b, "\x01".b, "\xa0\0".b].each do |extension|
    it "rejects missing, non-map, or trailing extension data #{extension.unpack1('H*')}" do
      expect { OpenPasskey::AuthData.parse(prefix + key + extension, true) }.to raise_error(OpenPasskey::WebAuthnError)
    end
  end
  it "rejects extensions without the ED flag" do
    no_ed = prefix.dup
    no_ed.setbyte(32, 0x41)
    expect { OpenPasskey::AuthData.parse(no_ed + key + "\xa0".b, true) }.to raise_error(OpenPasskey::WebAuthnError)
  end
end
