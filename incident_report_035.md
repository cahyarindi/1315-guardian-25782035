## Incident #1 - detected 2026-12-17 14:03:57
| Device | Code | Item | Actual |
|---|---|---|---|
| S1 | GS-04 | VLAN 535 | missing |

### Remediation attempt 1
```
ansible-playbook -i inventory.yaml deploy_golden.yaml --limit S1 -> exit 0
S1                         : ok=3    changed=1    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0
```

## Incident #2 - detected 2026-12-17 14:09:10
| Device | Code | Item | Actual |
|---|---|---|---|
| R1 | GS-02 | syslog | missing |

### Remediation attempt 1
```
ansible-playbook -i inventory.yaml deploy_golden.yaml --limit R1 -> exit 0
R1                         : ok=4    changed=1    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0
```

### Remediation attempt 2
```
ansible-playbook -i inventory.yaml deploy_golden.yaml --limit S1,S4 -> exit 0
S1                         : ok=3    changed=1    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0
S4                         : ok=3    changed=1    unreachable=0    failed=0    skipped=0    rescued=0    ignored=0
```

### Verified recovered (14:14:40)
Time to recover: 330 s after 2 attempt(s).

