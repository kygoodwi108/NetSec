'use strict';
const assert=require('node:assert/strict');
const classify=require('../../app/netsec-broken-arrow.js');
const base={state:'ready',mode:'simulated',active:false,rules_loaded:false,last_decision:'simulation_unverified'};
let s=classify(base);
assert.equal(s.label,'SIMULATION — NOT ARMED');
assert.equal(s.activation,'INACTIVE');
assert.match(s.caption,/lacked verified/);
s=classify({...base,mode:'armed',last_decision:'denied_unverified'});
assert.equal(s.label,'ARMED — STANDBY');
assert.equal(s.verification,'OPERATOR TOPOLOGY ATTESTATION ONLY');
s=classify({...base,active:true,rules_loaded:true,last_decision:'active'});
assert.equal(s.label,'BROKEN ARROW — ACTIVE');
assert.match(s.verification,/ISOLATION UNVERIFIED/);
assert.equal(classify({...base,active:true,last_decision:'activation_pending'}).label,'BROKEN ARROW — ACTIVATING');
assert.equal(classify({...base,active:true,last_decision:'enforcement_error'}).label,'CONTAINMENT FAILURE');
assert.equal(classify({...base,rules_loaded:true}).label,'CONTAINMENT FAILURE');
for(const state of ['stale','unavailable']){
 s=classify({...base,state,active:true,rules_loaded:true});
 assert.equal(s.label,'OFFLINE / UNKNOWN');
 assert.match(s.activation,/LAST KNOWN ACTIVE/);
 assert.equal(s.verification,'UNKNOWN');
}
assert.equal(classify({}).label,'OFFLINE / UNKNOWN');
assert.equal(classify({...base,active:'false'}).label,'OFFLINE / UNKNOWN');
console.log('Broken Arrow status classification PASS');
