/* Syntax-transpile the public SDK wrapper with the already pinned TypeScript tool.
 * This is not semantic typechecking or a native/application build.
 */
const fs=require('node:fs'),path=require('node:path');
const ts=require(path.resolve('generator/typescript/node_modules/typescript'));
const root=path.resolve('out/wrapper'),src=path.join(root,'src');
if(ts.version!=='5.9.3')throw Error('Unreviewed TypeScript version');
let count=0;
function visit(dir){
 for(const item of fs.readdirSync(dir,{withFileTypes:true})){
  const file=path.join(dir,item.name);
  if(item.isSymbolicLink())throw Error('No wrapper source symlinks');
  if(item.isDirectory()){visit(file);continue;}
  if(!/\.tsx?$/.test(file)||/\.d\.ts$/.test(file))continue;
  const relative=path.relative(src,file).replace(/\.tsx?$/,'.js');
  for(const[kind,module]of [['commonjs',ts.ModuleKind.CommonJS],['module',ts.ModuleKind.ESNext]]){
   const result=ts.transpileModule(fs.readFileSync(file,'utf8'),{fileName:file,reportDiagnostics:true,
    compilerOptions:{target:ts.ScriptTarget.ES2020,module,jsx:ts.JsxEmit.ReactJSX,isolatedModules:true,sourceMap:false}});
   const errors=(result.diagnostics||[]).filter(x=>x.category===ts.DiagnosticCategory.Error);
   if(errors.length)throw Error(ts.formatDiagnosticsWithColorAndContext(errors,{getCanonicalFileName:f=>f,getCurrentDirectory:()=>root,getNewLine:()=> '\n'}));
   const dest=path.join(root,'lib',kind,relative);fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,result.outputText);
  }
  count++;
 }
}
visit(src);
if(!count)throw Error('No wrapper TS sources');
const packageFile=path.join(root,'package.json'),pkg=JSON.parse(fs.readFileSync(packageFile,'utf8'));
pkg.scripts={};delete pkg.devDependencies;
delete pkg.typesVersions;
pkg.version='0.10.2-sdk0201r03';
// Build/downloader-only dependencies are not retained in the runnable SDK package.
// Both runtime paths share the same separately bundled, reviewed core identity.
pkg.dependencies={'@ubjs/core':'0.31.0-8.sdk0322r02','uniffi-bindgen-react-native':'0.31.0-8.sdk0322r02'};
pkg.files=['src','lib','android','ios','cpp','build','*.podspec','react-native.config.js','LICENSE','ubrn.yaml'];
pkg.types='./src/index.tsx';
pkg.exports={'.':{import:{types:'./src/index.tsx',default:'./lib/module/index.js'},require:{types:'./src/index.tsx',default:'./lib/commonjs/index.js'}}};
for(const[name,type]of [['commonjs','commonjs'],['module','module']])fs.writeFileSync(path.join(root,'lib',name,'package.json'),JSON.stringify({type}));
for(const entry of [pkg.main,pkg.module,pkg.types])if(!entry||!fs.existsSync(path.resolve(root,entry)))throw Error('Missing SDK wrapper package entrypoint: '+entry);
fs.writeFileSync(packageFile,JSON.stringify(pkg,null,2));
console.log(JSON.stringify({wrapperFilesTranspiled:count,typeScriptVersion:ts.version,semanticTypecheck:false,nativeCompilation:false,upstreamScriptsExecuted:false}));
