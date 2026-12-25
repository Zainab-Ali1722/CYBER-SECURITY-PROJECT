\# Appendices



\## Appendix A: Test Cases Summary



| Category | Test Name | Expected | Actual |

|---|---|---|---|

| Positive | test\_positive\_r1 | R1 alert fires | Passed |

| Positive | test\_positive\_r2 | R2 alert fires | Passed |

| Positive | test\_positive\_r3 | R3 alert fires | Passed |

| Positive | test\_positive\_r5 | R5 alert fires | Passed |

| Negative | test\_negative\_normal\_activity | No R5 alert | Passed |

| Boundary | test\_boundary\_r1 | u4 no, u5 yes, u6 yes | Passed |

| Malformed | test\_malformed\_input | 4 valid, 3 malformed | Passed |

| Integration | test\_integration\_full\_pipeline | 13 events, 4 alerts | Passed |

| Performance | test\_performance\_public\_sample | < 5s for 804 events | Passed |

| Repeatability | test\_repeatability | identical signatures | Passed |



Total: 19 passed (1 parser + 8 rule + 10 system tests).



\## Appendix B: Data Dictionary



| Field | Type | Description |

|---|---|---|

| timestamp | ISO 8601 string | Event time |

| source | string | Log source/server |

| event\_type | string | LOGIN\_FAILED, LOGIN\_SUCCESS, UNKNOWN |

| username | string | Account name (extracted from message if possible) |

| source\_ip | string | Originating IP |

| message | string | Raw log message |

| is\_suspicious | 0/1 (eval only) | Ground-truth label |

| expected\_rule | string (eval only) | Expected detection rule |



\## Appendix C: Rule Configuration



```python

R1\_THRESHOLD = 5

R1\_WINDOW\_MINUTES = 10

R2\_FAIL\_THRESHOLD = 3

R2\_WINDOW\_MINUTES = 10

R5\_THRESHOLD = 3

R5\_WINDOW\_MINUTES = 10

```



\## Appendix D: Team Contribution Statement



\- \*\*Student A (Zainab Ali):\*\* Parser, dataset preparation, storage, CLI, pipeline, integration, report sections.

\- \*\*Student B (Hina):\*\* Data conversion, documentation, design, literature review, testing support.

\- \*\*Both:\*\* Normalizer, detection rules (R1/R2/R3/R5), evaluation, report review, demo/viva preparation.



\*(Adjust names/roles to match your actual split.)\*

