-- Write-style API calls outside the approved regions in the last 7 days.
-- Edit the approved list. Global services are logged in us-east-1.
SELECT awsregion,
       eventsource,
       eventname,
       useridentity.arn AS principal,
       count(*)         AS calls
FROM cloudtrail_logs
WHERE awsregion NOT IN ('us-east-1', 'us-west-2')
  AND readonly = 'false'
  AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '7' day
GROUP BY 1, 2, 3, 4
ORDER BY calls DESC
LIMIT 100;
