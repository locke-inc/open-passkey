-- Run with psql -XqAt -v ON_ERROR_STOP=1 using a read-only Gateway role.
-- Redirect stdout to a restricted file. Never export PRF salts or vault data.
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT COALESCE(jsonb_agg(record ORDER BY rp_id, credential_id), '[]'::jsonb)
FROM (
  SELECT rp_id, credential_id, jsonb_build_object(
    'rpId', rp_id,
    'credentialId', rtrim(translate(replace(encode(credential_id, 'base64'), E'\n', ''), '+/', '-_'), '='),
    'publicKeyCose', rtrim(translate(replace(encode(public_key_cose, 'base64'), E'\n', ''), '+/', '-_'), '='),
    'enrolledAt', created_at,
    'legacyCredentialFormat', NULL,
    'enrollmentProvenance', NULL,
    'verifierPolicy', 'unknown'
  ) AS record
  FROM credentials
) AS exported;
COMMIT;
