-- A message takes its cursor when it becomes visible (server-api Submit message), not when stored, so a
-- recipient's cursor never passes a message still awaiting blobs. NULL until then.
ALTER TABLE messages ALTER COLUMN cursor DROP DEFAULT, ALTER COLUMN cursor DROP NOT NULL;

-- A user is listed while not removed by a CRL and both certificates are within their validity (4.6):
-- not_after is the earlier notAfter of the pair. Rows from before this column count as unexpired.
ALTER TABLE users ADD COLUMN not_after BIGINT NOT NULL DEFAULT 9223372036854775807;
