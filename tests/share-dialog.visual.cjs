const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const root=path.join(__dirname,'..');
const output=process.env.VISUAL_OUTPUT;
if(!output)throw new Error('VISUAL_OUTPUT is required');
const png=fs.readFileSync(process.env.QR_FIXTURE_PNG);
const template=fs.readFileSync(path.join(root,'web/templates/index.html'));
(async()=>{
 fs.mkdirSync(output,{recursive:true});
 const browser=await chromium.launch({executablePath:process.env.CHROME_EXECUTABLE,headless:true,args:['--disable-background-networking','--disable-component-update']});
 const results=[];const errors=[];const qrRequests=[];
 try {
  const page=await browser.newPage({viewport:{width:1200,height:900}});
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',async route=>{
   const req=route.request();const url=new URL(req.url());
   if(url.origin!=='http://trojan.test')throw new Error('unexpected external request: '+url.origin);
   const pathname=url.pathname;
   if(pathname==='/')return route.fulfill({contentType:'text/html',body:template});
   if(pathname.startsWith('/static/')){
    const local=path.join(root,'web/templates',pathname);
    if(fs.existsSync(local))return route.fulfill({contentType:pathname.endsWith('.css')?'text/css':'text/javascript',body:fs.readFileSync(local)});
   }
   if(pathname==='/common/qrcode'){
    qrRequests.push({method:req.method(),path:url.pathname,query:url.search,data:new URLSearchParams(req.postData()).get('data')});
    return route.fulfill({contentType:'image/png',body:png});
   }
   let payload={Msg:'success',Data:{}};
   if(pathname==='/auth/check')payload={code:200,data:{title:'Local fixture'}};
   if(pathname==='/auth/loginUser')payload={code:200,data:{role:'admin',username:'fixture'}};
   if(pathname==='/common/activeUsers')payload.Data={onlineUsers:[],users:[]};
   if(pathname==='/trojan/user')payload.Data={domain:'audit.invalid',port:443,userList:[{ID:1,Username:'fixture-user',Password:Buffer.from('TEST_ONLY').toString('base64'),Quota:-1,Upload:0,Download:0,ExpiryDate:''}]};
   return route.fulfill({contentType:'application/json',body:JSON.stringify(payload)});
  });
  await page.goto('http://trojan.test/');
  await page.locator('.tab[data-tab="users"]').click();
  await page.locator('#allUserRows [data-user-action="share"]').first().click();
  await page.waitForFunction(()=>['trojanQr','clashQr','ssQr'].every(id=>{const img=document.getElementById(id);return img.complete&&img.naturalWidth>0;}));
  for(const width of [390,768,1200,1920]){
   await page.setViewportSize({width,height:900});
   const size=await page.evaluate(()=>{
    const d=document.querySelector('#shareDialog');d.scrollTop=0;
    const b=d.getBoundingClientRect();
    const cards=[...d.querySelectorAll('.shareGrid section')].map(card=>{const r=card.getBoundingClientRect();return {left:r.left,right:r.right,width:r.width};});
    return {viewport:innerWidth,dialogWidth:b.width,clientWidth:d.clientWidth,scrollWidth:d.scrollWidth,cards,inside:cards.every(c=>c.left>=b.left&&c.right<=b.right)};
   });
   assert.equal(size.inside,true);assert.ok(size.scrollWidth<=size.clientWidth+1);
   await page.locator('#ssQr').scrollIntoViewIfNeeded();assert.equal(await page.locator('#ssQr').isVisible(),true);
   await page.evaluate(()=>{document.querySelector('#shareDialog').scrollTop=0;});
   await page.screenshot({path:path.join(output,`share-${width}.png`)});results.push(size);
  }
  assert.equal(qrRequests.length,3);assert.ok(qrRequests.every(r=>r.method==='POST'&&r.query===''));
  assert.ok(qrRequests.some(r=>r.data==='trojan://TEST_ONLY@audit.invalid:443#audit.invalid%3A443'));
  await page.locator('#shareDialog [data-close]').first().click();
  await page.waitForFunction(()=>!document.querySelector('#shareDialog').open&&['trojanQr','clashQr','ssQr'].every(id=>!document.getElementById(id).hasAttribute('src')));
  assert.deepEqual(errors,[]);
  fs.writeFileSync(path.join(output,'visual-results.json'),JSON.stringify({fixtureOnly:true,network:'all requests intercepted at virtual origin',qrImageScope:'known harmless encoder fixture; QR POST data checked separately',results,qrPostRequests:qrRequests.length,dialogCloseClearedImages:true,pageErrors:errors},null,2)+'\n');
  console.log(JSON.stringify({viewports:results.map(r=>r.viewport),allCardsFitHorizontally:true,qrPostRequests:qrRequests.length,dialogCloseClearedImages:true,pageErrors:errors}));
 }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
