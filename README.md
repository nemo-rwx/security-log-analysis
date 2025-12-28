# Security Log Analysis – Brute Force Detection

## Overview

This project demonstrates security log analysis by parsing authentication logs to detect brute-force login attempts.

## Tools Used

- Python
- SQLite
- Regular Expressions

## Methodology

- Parsed authentication logs
- Extracted timestamp, user, IP, and status
- Stored data in SQLite
- Correlated failed login attempts using SQL logic

## Detection Logic

Multiple failed login attempts from the same IP address were flagged as potential brute-force attacks.

## Outcome

Successfully identified suspicious IP addresses exhibiting abnormal login behavior.
