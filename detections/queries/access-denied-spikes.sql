-- Principals with many AccessDenied results in an hour (permission probing / enumeration).
SELECT useridentity.arn                         AS principal,
       date_trunc('hour', from_iso8601_timestamp(eventtime)) AS hour,
       count(*)                                 AS denied,
       count(DISTINCT eventname)                AS distinct_actions
FROM cloudtrail_logs
WHERE errorcode IN ('AccessDenied', 'Client.UnauthorizedOperation', 'UnauthorizedOperation')
  AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '2' day
GROUP BY 1, 2
HAVING count(*) >= 50 AND count(DISTINCT eventname) >= 10
ORDER BY denied DESC;
