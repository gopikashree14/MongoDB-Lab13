

\# MongoDB Lab 13



\## Objective

To configure MongoDB authentication and replica-set security using Docker.



\## Environment

\- Docker Desktop

\- MongoDB

\- MongoDB Shell (mongosh)

\- Replica set: rs0



\## Tests Performed

1\. Verified login using the labadmin account.

2\. Checked authenticated user information.

3\. Tested access to protected user information without credentials.

4\. Inspected MongoDB server configuration.



\## Results

Authentication with valid credentials succeeded.

An unauthenticated request to retrieve user information was rejected with an authentication error.



\## Files

\- docker-compose.yml: Docker configuration, with secrets removed before publication.

\- README.md: Experiment details and results.



\## Security Note

Passwords and replica-set key files must be stored securely and must not be published.



