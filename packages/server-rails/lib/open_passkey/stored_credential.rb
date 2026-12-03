# frozen_string_literal: true

module OpenPasskey
  class StoredCredential
    attr_reader :credential_id, :public_key_cose, :user_id, :prf_salt, :prf_supported
    attr_accessor :sign_count
    attr_reader :legacy_credential_format

    def initialize(credential_id:, public_key_cose:, sign_count:, user_id:,
                   prf_salt: nil, prf_supported: false, legacy_credential_format: nil)
      @credential_id = credential_id
      @public_key_cose = public_key_cose
      @sign_count = sign_count
      @user_id = user_id
      @prf_salt = prf_salt
      @prf_supported = prf_supported
      @legacy_credential_format = legacy_credential_format # Audited provenance only.
    end
  end
end
