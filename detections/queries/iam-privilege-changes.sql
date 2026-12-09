-- IAM changes that can grant or persist access, last 14 days.
SELECT eventtime,
       eventname,
       useridentity.arn AS actor,
       requestparameters,
       sourceipaddress
FROM cloudtrail_logs
WHERE eventsource = 'iam.amazonaws.com'
  AND eventname IN (
        'AttachUserPolicy', 'AttachRolePolicy', 'AttachGroupPolicy',
        'PutUserPolicy', 'PutRolePolicy', 'PutGroupPolicy',
        'CreatePolicyVersion', 'SetDefaultPolicyVersion',
        'UpdateAssumeRolePolicy', 'CreateRole', 'CreateUser',
        'AddUserToGroup', 'CreateLoginProfile', 'UpdateLoginProfile')
  AND errorcode IS NULL
  AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '14' day
ORDER BY eventtime DESC;
