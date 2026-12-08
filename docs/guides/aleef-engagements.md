# Aleef engagements: the simulator fields

An Aleef engagement is the signed record that authorises every Aleef run and velocity probe. It is created through
`POST /api/aleef/engagements`. Nothing is sent to a target without a valid engagement, and the engagement's window,
target scope and origins are checked on every request.

## Simulator fields (money operations)

```json
{
  "environment": "uat",
  "hosts": ["https://uat.bank.example:8443"],
  "simulatedRail": true,
  "simulatorAccounts": ["SYN-ACC-001"],
  "simulatorBeneficiaries": ["SYN-BEN-001"],
  "operations": ["POST /v2/payments"]
}
```

- **`simulatorAccounts`**: the synthetic accounts a velocity probe may debit. The administrator declares them here; a
  request cannot name its own account. The velocity probe refuses to run when this list is empty, and refuses any
  account not on it.
- **`simulatorBeneficiaries`**: the synthetic payees a money request may name in `beneficiary_id`. Any other beneficiary
  is refused before the request is sent. Money operations also refuse to run when this list is empty.
- **`simulatedRail`**: must be `true` for money operations. It records that the payment rail is a simulator.
- **`operations`**: the money operation must be listed, as `"METHOD /path"`. Unlisted money operations never run.

## Why

Money operations can move funds. These fields are the only way to show the target is a simulator and which accounts
are allowed to be used. They are declared by the administrator, in the signed record, so a request cannot widen them.
Use sandbox accounts that exist only in the test bank. Never put a real account or payee here.

## Sandbox only

Engagements are accepted for `lab` and `uat` environments only. A production engagement is refused.
