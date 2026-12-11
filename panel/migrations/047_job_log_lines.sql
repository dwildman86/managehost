-- Job output, one row per line, folded into jobs.log once when the job finishes.
-- Appending to jobs.log line by line rewrote the whole log for every line, and
-- MySQL's binary log kept each copy: gigabytes a day on a busy control server.
CREATE TABLE job_log_lines (
    id      BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    job_id  BIGINT UNSIGNED NOT NULL,
    line    TEXT            NOT NULL,
    KEY idx_job_log_lines_job (job_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
