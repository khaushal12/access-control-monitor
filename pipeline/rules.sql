-- pipeline/rules.sql
-- Build curated tables + findings + evidence for the demo

-- 0) Drop outputs (safe for reruns)
DROP TABLE IF EXISTS findings;
DROP TABLE IF EXISTS finding_evidence;
DROP TABLE IF EXISTS evidence_events;

-- 1) Load curated tables
CREATE OR REPLACE TABLE users AS
SELECT * FROM read_csv_auto('data/raw/users.csv');

CREATE OR REPLACE TABLE terminations AS
SELECT
  user_id,
  CAST(termination_time AS TIMESTAMP) AS termination_time
FROM read_csv_auto('data/raw/terminations.csv');

CREATE OR REPLACE TABLE tickets AS
SELECT
  ticket_id,
  CAST(created_time AS TIMESTAMP) AS created_time,
  CAST(approved_time AS TIMESTAMP) AS approved_time,
  status
FROM read_csv_auto('data/raw/tickets.csv');

CREATE OR REPLACE TABLE access_events AS
SELECT
  event_id,
  CAST(event_time AS TIMESTAMP) AS event_time,
  system,
  actor,
  target_user,
  action,
  role,
  ticket_id
FROM read_csv_auto('data/raw/access_events.csv');

CREATE OR REPLACE TABLE uar_reviews AS
SELECT
  review_id,
  system,
  CAST(review_period_end AS DATE) AS review_period_end,
  reviewer,
  target_user,
  decision,
  CAST(review_time AS TIMESTAMP) AS review_time
FROM read_csv_auto('data/raw/uar_reviews.csv');

-- 2) Evidence events (for drilldown)
CREATE OR REPLACE TABLE evidence_events AS
SELECT
  event_id,
  event_time,
  system,
  actor,
  target_user,
  action,
  role,
  ticket_id,
  'access_events' AS raw_ref
FROM access_events;

-- 3) Control rule views

-- (A) Terminated users still logging in
CREATE OR REPLACE VIEW v_terminated_still_active AS
SELECT
  'TERMINATED_STILL_ACTIVE' AS control_type,
  ae.system AS system,
  CASE WHEN COUNT(*) >= 3 THEN 'HIGH' ELSE 'MED' END AS severity,
  MAX(ae.event_time) AS finding_time,
  t.user_id AS target_user,
  'Terminated user has login activity after termination time.' AS summary
FROM terminations t
JOIN access_events ae
  ON ae.target_user = t.user_id
 AND ae.action = 'LOGIN'
 AND ae.event_time > t.termination_time
GROUP BY ae.system, t.user_id;

-- (B) Access removal delayed after termination (>48h)
CREATE OR REPLACE VIEW v_access_removal_delayed AS
WITH first_disable AS (
  SELECT
    t.user_id,
    MIN(ae.event_time) AS first_disable_time,
    ANY_VALUE(ae.system) AS system
  FROM terminations t
  JOIN access_events ae
    ON ae.target_user = t.user_id
   AND ae.action = 'DISABLE_ACCOUNT'
   AND ae.event_time > t.termination_time
  GROUP BY t.user_id
)
SELECT
  'ACCESS_REMOVAL_DELAYED' AS control_type,
  fd.system AS system,
  CASE
    WHEN DATE_DIFF('hour', t.termination_time, fd.first_disable_time) > 96 THEN 'HIGH'
    ELSE 'MED'
  END AS severity,
  fd.first_disable_time AS finding_time,
  t.user_id AS target_user,
  'Account disable occurred late after termination (threshold 48h).' AS summary
FROM terminations t
JOIN first_disable fd
  ON fd.user_id = t.user_id
WHERE DATE_DIFF('hour', t.termination_time, fd.first_disable_time) > 48;

-- (C) Privileged role added without approved ticket (or missing ticket)
CREATE OR REPLACE VIEW v_privilege_added_no_ticket AS
SELECT
  'PRIVILEGE_ADDED_NO_TICKET' AS control_type,
  ae.system AS system,
  'HIGH' AS severity,
  ae.event_time AS finding_time,
  ae.target_user AS target_user,
  'Privileged role added without an approved ticket before the change.' AS summary
FROM access_events ae
LEFT JOIN tickets tk
  ON tk.ticket_id = ae.ticket_id
WHERE ae.action = 'ADD_ROLE'
  AND ae.role IN ('Global Admin','Domain Admin','Security Admin')
  AND (
    ae.ticket_id IS NULL
    OR tk.ticket_id IS NULL
    OR tk.status <> 'APPROVED'
    OR tk.approved_time > ae.event_time
  );

-- (D) Privileged user missing from UAR coverage (latest period)
CREATE OR REPLACE VIEW v_priv_user_not_reviewed AS
WITH latest_period AS (
  SELECT MAX(review_period_end) AS period_end FROM uar_reviews
),
priv_users AS (
  SELECT DISTINCT
    system,
    target_user
  FROM access_events
  WHERE action = 'ADD_ROLE'
    AND role IN ('Global Admin','Domain Admin','Security Admin')
)
SELECT
  'PRIV_USER_NOT_REVIEWED' AS control_type,
  pu.system AS system,
  'MED' AS severity,
  CAST(lp.period_end AS TIMESTAMP) AS finding_time,
  pu.target_user AS target_user,
  'Privileged user missing from UAR review coverage for the latest period.' AS summary
FROM priv_users pu
CROSS JOIN latest_period lp
LEFT JOIN uar_reviews ur
  ON ur.system = pu.system
 AND ur.target_user = pu.target_user
 AND ur.review_period_end = lp.period_end
WHERE ur.review_id IS NULL;

-- 4) Materialize findings
CREATE OR REPLACE TABLE findings AS
SELECT
  md5(control_type || '|' || system || '|' || target_user || '|' || CAST(finding_time AS VARCHAR)) AS finding_id,
  control_type,
  system,
  severity,
  finding_time,
  target_user,
  summary,
  'OPEN' AS status
FROM (
  SELECT * FROM v_terminated_still_active
  UNION ALL
  SELECT * FROM v_access_removal_delayed
  UNION ALL
  SELECT * FROM v_privilege_added_no_ticket
  UNION ALL
  SELECT * FROM v_priv_user_not_reviewed
);

-- 5) Map evidence events to each finding (simple but effective for demo)
CREATE OR REPLACE TABLE finding_evidence AS
SELECT
  f.finding_id,
  e.event_id
FROM findings f
JOIN evidence_events e
  ON e.system = f.system
 AND e.target_user = f.target_user
WHERE
  (f.control_type = 'TERMINATED_STILL_ACTIVE'
    AND e.action = 'LOGIN'
    AND e.event_time >= f.finding_time - INTERVAL 30 DAY)
  OR
  (f.control_type = 'ACCESS_REMOVAL_DELAYED'
    AND e.action IN ('DISABLE_ACCOUNT','LOGIN')
    AND e.event_time >= f.finding_time - INTERVAL 14 DAY)
  OR
  (f.control_type = 'PRIVILEGE_ADDED_NO_TICKET'
    AND e.action = 'ADD_ROLE'
    AND e.role IN ('Global Admin','Domain Admin','Security Admin')
    AND e.event_time = f.finding_time)
  OR
  (f.control_type = 'PRIV_USER_NOT_REVIEWED'
    AND e.action IN ('ADD_ROLE','REMOVE_ROLE')
    AND e.role IN ('Global Admin','Domain Admin','Security Admin'));
