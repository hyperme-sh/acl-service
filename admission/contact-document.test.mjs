import { witnessedAccounts } from './witness-fixture.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {lengthPrefixed} from 'sociacl-ids';
import {contactDocument} from './contact-document.mjs';
const {now, owner, member, take, sign, accounts, contextFor} = witnessedAccounts();

const base=()=>({action:'write',owner,tenant:'tenant',source:'source',kind:'vault',revision:0,fence:'ef'.repeat(32),payload:Buffer.alloc(28,1).toString('base64')});
function signed(input=base(),key=1) {
 const bytes=Buffer.from(input.payload,'base64');
 return {...input,signature:sign(take(lengthPrefixed(['s3rch-contact-document-v1',input.tenant,input.source,input.owner,input.kind,String(input.revision),String(now),input.fence,createHash('sha256').update(bytes).digest('hex')])),key)};
}
test('current owner can sign encrypted state, other keys and changed scopes refuse',()=>{
 const input=signed();assert.equal(contactDocument(accounts,contextFor,now,input).currentKey,owner);
 for(const patch of [{tenant:'other'},{source:'other'},{owner:member},{kind:'descriptor'},{revision:1},{fence:'00'.repeat(32)},{payload:Buffer.alloc(28,2).toString('base64')},{signature:'bad'}])assert.throws(()=>contactDocument(accounts,contextFor,now,{...input,...patch}));
 assert.throws(()=>contactDocument(accounts,contextFor,now,signed(base(),2)));
 assert.throws(()=>contactDocument(accounts,contextFor,now+1,input));
});
test('unknown or incomplete owner history refuses',()=>{
 assert.throws(()=>contactDocument(new Map(),contextFor,now,signed()));
 for(const patch of [{frozen:true},{genesis:{}},{entries:[{issuedAt:now+1}]}]){
  const changed=new Map(accounts);changed.set(owner,{...accounts.get(owner),...patch});assert.throws(()=>contactDocument(changed,contextFor,now,signed()));
 }
});
test('signed disable retains a descriptor revision without an advertisement',()=>{
 const input=signed({...base(),kind:'descriptor',payload:Buffer.from(JSON.stringify({advertisement:null})).toString('base64')});
 assert.equal(contactDocument(accounts,contextFor,now,input).currentKey,owner);
 for(const value of [{}, {advertisement:{}}, {advertisement:null,extra:1}])assert.throws(()=>contactDocument(accounts,contextFor,now,signed({...base(),kind:'descriptor',payload:Buffer.from(JSON.stringify(value)).toString('base64')})));
});
test('active descriptor must match current owner and committed revision',async()=>{
 const {firstContactDescriptorBytes}=await import('sociacl-ids/first-contact');
 const advertisement={v:1,owner,issuedAt:now,descriptor:{channelId:'ab'.repeat(32),revision:1,encryptionEpub:accounts.get(owner).genesis.epub,expiresAt:now+300,maxLifetimeSeconds:300,maxMessageBytes:1024}};
 advertisement.sig=sign(firstContactDescriptorBytes(advertisement),1);
 const input=signed({...base(),kind:'descriptor',payload:Buffer.from(JSON.stringify({advertisement})).toString('base64')});
 assert.equal(contactDocument(accounts,contextFor,now,input).currentKey,owner);
 assert.throws(()=>contactDocument(accounts,contextFor,now,signed({...input,revision:1})));
});
