# frozen_string_literal: true

require "spec_helper"

RSpec.describe OpenPasskey::PasskeyHandler do
  let(:config) do
    c = OpenPasskey::Config.new
    c.rp_id = "example.com"
    c.rp_display_name = "Example"
    c.origin = "https://example.com"
    c
  end

  let(:handler) { OpenPasskey::PasskeyHandler.new(config) }

  describe "#begin_registration" do
    it "returns valid options" do
      options = handler.begin_registration("user1", "alice")

      expect(options[:challenge]).not_to be_nil
      expect(options[:rp][:id]).to eq("example.com")
      expect(options[:rp][:name]).to eq("Example")
      expect(options[:user][:name]).to eq("alice")
      expect(options[:pubKeyCredParams].length).to eq(5)
      expect(options[:pubKeyCredParams].map { |param| param[:alg] }).to eq([-65538, -50, -35, -257, -7])
    end

    it "raises on empty userId" do
      expect { handler.begin_registration("", "alice") }.to raise_error(OpenPasskey::PasskeyError)
    end

    it "raises on empty username" do
      expect { handler.begin_registration("user1", "") }.to raise_error(OpenPasskey::PasskeyError)
    end
  end

  [false, true].each do |enabled|
    it "uses trusted SLH policy #{enabled} for enrollment and authentication" do
      require "json"
      vectors = File.expand_path("../../../spec/vectors", __dir__)
      registration = JSON.parse(File.read(File.join(vectors, "slhdsa128s_registration.json")))["vectors"][0]["input"]
      authentication = JSON.parse(File.read(File.join(vectors, "slhdsa128s_authentication.json")))["vectors"][0]["input"]
      config.experimental_slh_dsa = enabled
      options = handler.begin_registration("owner", "reader")
      expect(options[:pubKeyCredParams].map { |p| p[:alg] }).to eq(enabled ? [-65538, -50,-65537,-35,-257,-7] : [-65538, -50,-35,-257,-7])
      credential = registration["credential"]
      credential["experimentalSlhDsa"] = true
      credential["response"]["experimentalSlhDsa"] = true
      config.challenge_store.store("owner", JSON.generate({challenge: registration["expectedChallenge"], prfSalt: "AA"}), 300)
      if enabled
        expect(handler.finish_registration("owner", credential)[:registered]).to be(true)
      else
        expect { handler.finish_registration("owner", credential) }.to raise_error(OpenPasskey::PasskeyError)
      end
      config.credential_store.store(OpenPasskey::StoredCredential.new(
        credential_id: OpenPasskey::Base64Url.decode(authentication["credential"]["id"]),
        public_key_cose: OpenPasskey::Base64Url.decode(authentication["storedPublicKeyCose"]), sign_count: 0, user_id: "owner"))
      config.challenge_store.store("owner", authentication["expectedChallenge"], 300)
      credential = authentication["credential"]
      credential["experimentalSlhDsa"] = true
      if enabled
        expect(handler.finish_authentication("owner", credential)[:authenticated]).to be(true)
      else
        expect { handler.finish_authentication("owner", credential) }.to raise_error(OpenPasskey::PasskeyError)
      end
    end
  end

  describe "#begin_authentication" do
    it "returns valid options" do
      options = handler.begin_authentication("user1")

      expect(options[:challenge]).not_to be_nil
      expect(options[:rpId]).to eq("example.com")
      expect(options[:userVerification]).to eq("preferred")
    end

    it "works with empty userId for discoverable" do
      options = handler.begin_authentication("")
      expect(options[:challenge]).not_to be_nil
      expect(options).not_to have_key(:allowCredentials)
    end
  end
end
