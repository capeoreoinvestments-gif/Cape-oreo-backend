BEGIN;

-- Every Cape Oreo account needs one stable, case-insensitive referral code.
-- Older duplicate codes are repaired deterministically before the unique index
-- is installed. Missing codes are backfilled with 64-bit random suffixes.
WITH ranked_codes AS (
  SELECT id,
         ROW_NUMBER() OVER (
           PARTITION BY UPPER(BTRIM(referral_code))
           ORDER BY created_at NULLS LAST, id
         ) AS row_number
  FROM users
  WHERE referral_code IS NOT NULL AND BTRIM(referral_code) <> ''
),
repair_ids AS (
  SELECT id FROM ranked_codes WHERE row_number > 1
)
UPDATE users AS u
SET referral_code = 'CAPE-' || UPPER(SUBSTR(
      MD5(RANDOM()::text || CLOCK_TIMESTAMP()::text || u.id), 1, 16
    )),
    updated_at = COALESCE(u.updated_at, NOW()::text)
WHERE u.referral_code IS NULL
   OR BTRIM(u.referral_code) = ''
   OR u.id IN (SELECT id FROM repair_ids);

UPDATE users
SET referral_code = UPPER(BTRIM(referral_code))
WHERE referral_code IS NOT NULL
  AND referral_code <> UPPER(BTRIM(referral_code));

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_referral_code_ci
  ON users (UPPER(referral_code))
  WHERE referral_code IS NOT NULL AND BTRIM(referral_code) <> '';

COMMIT;
