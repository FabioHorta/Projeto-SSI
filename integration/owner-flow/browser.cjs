/* global document */
let stage='start', browser;
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require(path.join(process.cwd(),'.tools/browser-tests/node_modules/playwright'));
(async()=>{
 const settings=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
 browser=await chromium.launch({headless:true});
 const context=await browser.newContext();
 await context.addCookies([{name:'__Host-session',value:settings.cookie,domain:'localhost',path:'/',httpOnly:true,secure:true,sameSite:'Lax'}]);
 const page=await context.newPage(); let plaintextSent=false;
 page.on('request',r=>{ if(r.method()==='POST' && r.postDataBuffer()?.includes(Buffer.from(settings.plaintext))) plaintextSent=true; });
 stage='initial-session'; await page.goto(settings.origin); console.log('Initial session cookie stored: '+Boolean((await context.cookies()).length)); await page.getByRole('heading',{name:'Local encrypted keys',exact:true}).waitFor();
 await page.getByLabel('Local key unlock password').fill(settings.password);
 stage='register'; await page.getByRole('button',{name:'Create and register local keys',exact:true}).click();
 await page.getByRole('status').filter({hasText:'Keys registered and unlocked'}).waitFor({timeout:30000});
 stage='reload-unlock'; await page.reload();
 await page.getByLabel('Local key unlock password').fill(settings.password);
 await page.getByRole('button',{name:'Unlock / recover registration',exact:true}).click();
 await page.getByRole('status').filter({hasText:'Local keys unlocked'}).waitFor({timeout:30000});
 stage='encrypted-upload'; await page.getByLabel('File to encrypt').setInputFiles({name:'<img src=x>.txt',mimeType:'text/plain',buffer:Buffer.from(settings.plaintext)});
 await page.getByRole('button',{name:'Encrypt and upload',exact:true}).click();
 await page.waitForFunction(()=>/pending|active/i.test(document.querySelector('[role=status]').textContent),{timeout:30000});
 for(let i=0;i<15 && !(await page.getByRole('button',{name:'Verify and download',exact:true}).count());i++){
  await page.waitForTimeout(1200); await page.getByRole('button',{name:'Retry pending encrypted upload',exact:true}).click();
  await page.waitForTimeout(500);
 }
 stage='verified-download'; const downloadPromise=page.waitForEvent('download',{timeout:30000});
 await page.getByRole('button',{name:'Verify and download',exact:true}).click();
 const download=await downloadPromise; const output=await download.path();
 if(fs.readFileSync(output,'utf8')!==settings.plaintext) throw Error('Downloaded bytes mismatch');
 if(plaintextSent) throw Error('Plaintext document crossed an API request');
 const fileId=(await page.locator('section p').first().textContent()).split(' ')[0];
 if(await page.locator('img').count()) throw Error('Filename became HTML');
 let unsafeDownload=false;
 page.on('download',()=>{unsafeDownload=true;});
 await page.route(settings.origin+'/files/*/content',async route=>{
   const response=await route.fetch(); if(response.status()!==200) throw Error('Tamper fixture requires an authenticated ciphertext response'); const body=await response.body();body[0]^=1;
   await route.fulfill({response,body});
 });
 await page.getByRole('button',{name:'Verify and download',exact:true}).click();
 await page.getByRole('status').filter({hasText:'Action did not complete'}).waitFor();
 if(unsafeDownload) throw Error('Tampered content became a download');
 const viewer=await browser.newContext();
 await viewer.addCookies([{name:'__Host-session',value:settings.other_cookie,domain:'localhost',path:'/',httpOnly:true,secure:true,sameSite:'Lax'}]);
 const viewerPage=await viewer.newPage();await viewerPage.goto(settings.origin);
 const denied=await viewerPage.evaluate(async id=>(await fetch('/files/'+id)).status,fileId);
 if(denied!==404) throw Error('Other user received owner file');
 await viewer.close();
 stage='logout'; await page.getByRole('button',{name:'Sign out',exact:true}).click();
 await page.getByRole('link',{name:'Sign in',exact:true}).waitFor();
 const status=await context.request.get(settings.origin+'/auth/session');
 if(status.status()!==401) throw Error('Logout did not invalidate session');
 console.log(JSON.stringify({browser_vault_reload:true,encrypted_upload:true,verified_download:true,plaintext_not_sent:true,logout:true,tampering_rejected:true,other_user_denied:true,filename_literal:true,file_id:fileId}));
 await browser.close();
})().catch(()=>{console.error('Owner browser integration failed at '+stage+'; private diagnostics withheld.');process.exitCode=1;}).finally(async()=>{if(browser)await browser.close();});
