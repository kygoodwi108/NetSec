'use strict';
const assert=require('node:assert/strict');
const {classify}=require('../../app/netsec-broken-arrow.js');
const cases=[
  [
    {
      "state": "ready",
      "mode": "simulated",
      "active": false,
      "rules_loaded": false,
      "last_decision": "initialized"
    },
    "SIMULATION MODE · NOT ARMED"
  ],
  [
    {
      "state": "ready",
      "mode": "armed",
      "active": false,
      "rules_loaded": false
    },
    "ARMED · STANDBY"
  ],
  [
    {
      "state": "ready",
      "mode": "armed",
      "active": false,
      "rules_loaded": false,
      "last_decision": "denied_unverified"
    },
    "ARMED · REQUEST DENIED"
  ],
  [
    {
      "state": "ready",
      "mode": "simulated",
      "active": false,
      "rules_loaded": false,
      "last_decision": "would_activate"
    },
    "SIMULATION · WOULD ACTIVATE"
  ],
  [
    {
      "state": "ready",
      "mode": "simulated",
      "active": false,
      "rules_loaded": false,
      "last_decision": "simulation_unverified"
    },
    "SIMULATION · REQUEST UNVERIFIED"
  ],
  [
    {
      "state": "ready",
      "mode": "simulated",
      "active": false,
      "rules_loaded": false,
      "last_decision": "restored_disarmed"
    },
    "RESTORED · SIMULATION MODE"
  ],
  [
    {
      "state": "ready",
      "mode": "armed",
      "active": true,
      "rules_loaded": true
    },
    "BROKEN ARROW · CONTAINMENT ACTIVE"
  ],
  [
    {
      "state": "ready",
      "mode": "simulated",
      "active": true,
      "rules_loaded": false,
      "last_decision": "enforcement_error"
    },
    "CONTAINMENT NOT CONFIRMED"
  ],
  [
    {
      "state": "ready",
      "mode": "armed",
      "active": false,
      "rules_loaded": true
    },
    "INCONSISTENT HOST STATUS"
  ],
  [
    {
      "state": "stale",
      "mode": "armed",
      "active": true,
      "rules_loaded": true
    },
    "LAST KNOWN CONTAINMENT · STATUS UNKNOWN"
  ],
  [
    {
      "state": "stale",
      "mode": "armed",
      "active": false,
      "rules_loaded": false
    },
    "STATUS UNKNOWN"
  ],
  [
    {
      "state": "ready",
      "mode": "armed",
      "active": false,
      "rules_loaded": null
    },
    "STATUS UNKNOWN"
  ],
  [
    {
      "state": "unavailable"
    },
    "STATUS UNKNOWN"
  ]
];
for(const [input,expected] of cases)assert.equal(classify(input)[1],expected);
console.log('Broken Arrow status: '+cases.length+' cases passed');
