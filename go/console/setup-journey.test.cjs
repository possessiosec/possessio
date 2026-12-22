// Copyright 2026 Under Protection. SPDX-License-Identifier: AGPL-3.0-only
// Synthetic DOM contract test of the shipped wizard; no browser rendering claim. It runs the shipped setupView and
// translation code with mocked API answers, for both stored interface languages (en, pt-BR): a deceive language chosen
// survives back/next, reaches the preview payload and completion, and no HTTP request leaves the test. It covers UI
// logic, not rendering, accessibility or browser-to-server integration; reloading the wizard is not promised to keep
// its draft checkboxes. Run from the repository root: bun test go/console/setup-journey.test.cjs
const {test}=require('node:test');const assert=require('node:assert/strict');const vm=require('node:vm');const fs=require('node:fs');
const source=fs.readFileSync(__dirname+'/static/app.js','utf8');
class Element{constructor(tag,attrs={}){this.tag=tag;this.children=[];this.handlers={};this.hidden=false;this.value='';this.textContent='';Object.assign(this,attrs);if(attrs.text)this.textContent=attrs.text;this.style={};}appendChild(c){this.children.push(c);if(this.tag==='select'&&(c.selected||this.children.length===1))this.value=c.value;return c;}addEventListener(k,f){this.handlers[k]=f;}setAttribute(k,v){this[k]=v;}click(){assert.equal(this.disabled===true,false);this.handlers.click?.();}}
const walk=n=>[n,...n.children.flatMap(walk)];const settle=()=>new Promise(resolve=>setImmediate(resolve));
for(const language of ['pt-BR','en'])test('wizard happy path preserves language and choices: '+language,async()=>{
 const store=new Map([['possessio.lang',language]]),calls=[];let root;const state={op:'operator',role:'admin',setupPending:true};
 const el=(tag,attrs,...children)=>{const n=new Element(tag,attrs||{});for(const c of children.flat(Infinity)){if(c!=null)n.appendChild(typeof c==='string'?new Element('text',{text:c}):c);}return n;};
 const context={window:{},navigator:{language:'en'},localStorage:{getItem:k=>store.get(k),setItem:(k,v)=>store.set(k,v)},state,el,show:n=>root=n,clear:n=>{n.children=[];return n;},when:x=>x,Blob,URL:{createObjectURL:()=> 'blob:fixture'},api:async(path,body)=>{calls.push({path,body});if(path==='/api/setup')return{status:200,body:{configured:true,admin:true,apps:[{name:'example',host:'example.com',scheme:'http',internal:'127.0.0.1',port:8080,prefix:'/'}],front:{provider:'none'},challenge:{provider:'native'},advisor:{key:'missing',applied:false},deceive_langs:['pt','en','es']}};if(path==='/api/setup/preview')return{status:200,body:{steps:[{id:'apps',command:'fixture apps'},{id:'deceive_langs',command:'fixture langs '+body.deceive_langs.join(',')}],warnings:[]}};if(path==='/api/setup/done')return{status:200,body:{}};throw Error('unexpected request '+path);}};
 vm.createContext(context);vm.runInContext(fs.readFileSync(__dirname+'/static/i18n.js','utf8'),context);context.I18N=context.window.I18N;
 vm.runInContext(source.slice(source.indexOf('  var lang ='),source.indexOf('\n  var state =')),context);
 vm.runInContext(source.slice(source.indexOf('  function t('),source.indexOf('  function el(')),context);
 const start=source.indexOf('  function setupView()'),end=source.indexOf('\n  // ---- protected applications',start);assert.ok(start>0&&end>start);vm.runInContext(source.slice(start,end)+'\nsetupView();',context);await settle();
 const label=k=>context.I18N[language][k]||context.I18N.en[k];const button=k=>walk(root).find(n=>n.tag==='button'&&n.textContent===label(k));
 button('setup.next').click();button('setup.next').click();
 const choice=walk(root).find(n=>n.type==='checkbox'&&n.value==='es');assert.ok(choice);choice.checked=true;
 button('setup.back').click();button('setup.next').click();assert.equal(choice.checked,true);
 button('setup.next').click();const ai=walk(root).find(n=>n.tag==='select'&&n.children.some(o=>o.value==='openai'));assert.ok(ai);assert.equal(ai.value,'none');assert.equal(walk(root).some(n=>n.type==='password'),false);ai.value='openai';ai.handlers.change();
 button('setup.prepare').click();await settle();const preview=calls.find(c=>c.path==='/api/setup/preview');assert.deepEqual(Array.from(preview.body.deceive_langs),['es']);assert.equal(preview.body.apps[0].host,'example.com');assert.deepEqual({...preview.body.advisor},{provider:'openai',language});
 button('setup.done').click();await settle();assert.equal(state.setupPending,false);assert.equal(button('setup.done').disabled,true);assert.equal(store.get('possessio.lang'),language);assert.equal(context.lang,language);
 assert.deepEqual(calls.map(c=>c.path),['/api/setup','/api/setup/preview','/api/setup/done']);
});
