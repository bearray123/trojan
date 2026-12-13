const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const script=path.resolve(__dirname,'../scripts/check-release-toolchain.sh');
for(const [version,status] of [['go1.25.8',2],['go1.26.2',2],['go1.26.9',2],['go1.26.10',0],['go1.27.2',2],['go1.27.3',0],['go1.26.10-custom',2],['go1.28.0',2]]){
 test(`release gate ${status===0?'accepts':'rejects'} ${version} without toolchain download`,()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'trojan-release-fixture-'));
  try{
   fs.writeFileSync(path.join(dir,'go'),'#!/bin/sh\n[ "$GOTOOLCHAIN" = local ] || exit 99\nprintf "%s\\n" "$FIXTURE_GO_VERSION"\n',{mode:0o755});
   const result=spawnSync('/bin/sh',[script],{encoding:'utf8',env:{...process.env,PATH:dir+path.delimiter+process.env.PATH,GOTOOLCHAIN:'auto',FIXTURE_GO_VERSION:version}});
   assert.equal(result.status,status,result.stdout+result.stderr);
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
 });
}
