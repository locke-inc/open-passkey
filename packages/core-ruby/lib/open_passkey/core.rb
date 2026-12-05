# frozen_string_literal: true

require_relative "error"
require_relative "base64url"
require_relative "cose"
require_relative "cbor_decoder"
require_relative "auth_data"
require_relative "client_data"
require_relative "es256"
require_relative "mldsa65"
require_relative "mldsa87"
require_relative "composite"
require_relative "signature"
require_relative "packed"
require_relative "registration_result"
require_relative "authentication_result"
require_relative "webauthn"

module OpenPasskey
end

require_relative "es384"
require_relative "rs256"
require_relative "slhdsa"

require_relative "composite87"
