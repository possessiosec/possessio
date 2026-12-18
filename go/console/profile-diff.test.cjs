// Copyright 2026 Under Protection. SPDX-License-Identifier: AGPL-3.0-only
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {compare,maxBytes,maxShown} = require('./static/profile-diff.js');
const profile = (lines = [], subject = 'example') => `profile possessio.${subject} {\n${lines.join('\n')}\n}\n`;
test('identical profiles', () => assert.equal(compare(profile(),profile(),'example').identical,true));
test('added and removed lines keep their direction', () => {
 const d=compare(profile(['  /old r,']),profile(['  /new r,']),'example');
 assert.deepEqual(d.added,{total:1,examples:['  /new r,']});
 assert.deepEqual(d.removed,{total:1,examples:['  /old r,']});
});
test('duplicate occurrences count separately', () => {
 const d=compare(profile(['a','a','b']),profile(['a','b','b']),'example');
 assert.deepEqual(d.added,{total:1,examples:['b']});assert.deepEqual(d.removed,{total:1,examples:['a']});
});
test('order-only changes remain visible', () => {
 const d=compare(profile(['a','b']),profile(['b','a']),'example');
 assert.equal(d.reordered,true);assert.equal(d.identical,false);assert.equal(d.added.total,0);assert.equal(d.removed.total,0);
});
test('CRLF and blank lines normalize',()=>assert.equal(compare(profile(['a']),profile(['','a','  ']).replace(/\n/g,'\r\n'),'example').identical,true));
test('indentation and comments remain literal',()=>{
 const d=compare(profile([' a','# first']),profile(['a','# second']),'example');assert.equal(d.added.total,2);assert.equal(d.removed.total,2);
});
test('another subject is rejected on either side',()=>{
 assert.throws(()=>compare(profile([],'other'),profile(),'example'),/profile/);
 assert.throws(()=>compare(profile(),profile([],'other'),'example'),/profile/);
});
test('missing, repeated and unclosed declarations are rejected',()=>{
 for(const s of ['plain text',profile(['profile possessio.example {']), 'profile possessio.example {\na'])assert.throws(()=>compare(s,profile(),'example'),/profile/);
});
test('invalid text and control characters are rejected',()=>{
 for(const s of [null,profile(['\0']),profile(['\ufffd'])])assert.throws(()=>compare(s,profile(),'example'),/invalid/);
});
test('byte limit is inclusive for ASCII',()=>{
 const prefix='profile possessio.example {\n',suffix='\n}';
 const s=prefix+'a'.repeat(maxBytes-prefix.length-suffix.length)+suffix;
 assert.equal(compare(s,s,'example').identical,true);assert.throws(()=>compare(s+' ',s,'example'),/large/);
});
test('UTF-8 byte limit rejects multibyte text below character limit',()=>assert.throws(()=>compare(profile(['é'.repeat(maxBytes/2)]),profile(),'example'),/large/));
test('line limit is inclusive and counts blank lines',()=>{
 const s='profile possessio.example {\n'+'\n'.repeat(24998)+'}';
 assert.equal(compare(s,s,'example').identical,true);assert.throws(()=>compare(s+'\n',s,'example'),/large/);
});
test('examples are bounded while totals remain exact',()=>{
 const d=compare(profile(),profile(Array.from({length:150},(_,i)=>'line '+i)),'example');
 assert.equal(d.added.total,150);assert.equal(d.added.examples.length,maxShown);assert.equal(d.added.examples[99],'line 99');
});
