# Data Dictionary

| Field Name | Data Type | Description |
| :--- | :--- | :--- |
| `timestamp` | String | The date and time of the event |
| `source` | String | The machine generating the log (e.g., linux-server) |
| `event_type` | String | The type of event (LOGIN_FAILED, LOGIN_SUCCESS, PRIVILEGE_CHANGE, ACCESS_DENIED) |
| `username` | String | The account involved in the event |
| `source_ip` | String | The IP address of the user |
| `message` | String | The raw log message |

**Data Limitations:** The dataset is a 5,000-row sample of the public Security-Gym dataset. It only covers Linux auth logs, meaning Windows Event Logs are not included.
