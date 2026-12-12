# Ethical Considerations and Data Privacy

For this project, we strictly adhere to responsible security practices:

1. **Authorized/Public Data Only:** We are using the public "Security-Gym" dataset. We did not attempt to access any unauthorized systems, networks, or private logs to collect this data.
2. **No Real PII:** The dataset contains real IP addresses and usernames from a simulated environment, but no actual confidential personal information (PII) or passwords were collected or exposed.
3. **Safe Handling:** Our Python code does not execute any log content. It only parses the text strings safely using standard libraries.
4. **No Disruptive Actions:** Our tool only generates alerts. It does not have the capability to block IP addresses, disable user accounts, or take automated destructive actions.
5. **Synthetic Testing:** We use a small synthetic file (`sample.csv`) for unit testing. This ensures that if a bug occurs in our parser, it affects only fake data.
