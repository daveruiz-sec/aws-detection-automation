# Hunting queries (Amazon Athena over CloudTrail)

These assume the standard CloudTrail table from the AWS docs, named `cloudtrail_logs`, partitioned by `date` or
`timestamp`. Replace partition filters with your own; **always filter by partition to control cost**.

| File | Question it answers |
|---|---|
| [`console-logins-without-mfa.sql`](console-logins-without-mfa.sql) | Who signed in to the console without MFA in the last 7 days? |
| [`new-access-keys.sql`](new-access-keys.sql) | Which static access keys were created recently, and by whom? |
| [`activity-in-unused-regions.sql`](activity-in-unused-regions.sql) | Is anything running in regions we do not use? |
| [`access-denied-spikes.sql`](access-denied-spikes.sql) | Which principals are probing permissions (enumeration)? |
| [`iam-privilege-changes.sql`](iam-privilege-changes.sql) | What IAM policy or trust changes happened? |
