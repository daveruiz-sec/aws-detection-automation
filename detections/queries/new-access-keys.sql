-- Static access keys created in the last 30 days.
SELECT eventtime,
       useridentity.arn         AS created_by,
       json_extract_scalar(requestparameters, '$.userName') AS for_user,
       sourceipaddress,
       awsregion
FROM cloudtrail_logs
WHERE eventname = 'CreateAccessKey'
  AND errorcode IS NULL
  AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '30' day
ORDER BY eventtime DESC;
