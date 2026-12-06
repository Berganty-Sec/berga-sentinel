// Before/after from real browser renders, with frozen identical synthetic fixtures.
import {createRequire} from 'node:module';
import {mkdir,readFile,writeFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
const require=createRequire(import.meta.url);
if(!process.env.BERGA_PLAYWRIGHT_MODULE)throw new Error('Existing local Playwright path required');
const {chromium}=require(process.env.BERGA_PLAYWRIGHT_MODULE);
const root=new URL('./',import.meta.url),review=new URL('reviews/refinement-01/',root),output=new URL('captures/',review);
await mkdir(output,{recursive:true});
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const beforeFixture=await readFile(new URL('before-source/fixtures.js',review));
const afterFixture=await readFile(new URL('fixtures.js',root));
assert.equal(digest(beforeFixture),digest(afterFixture),'Synthetic fixture changed');
const browser=await chromium.launch({channel:'msedge',headless:true,args:['--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run']});
let checks=1;const check=(condition,message)=>{assert.ok(condition,message);checks++;};
const errors=[],layouts=[];
const dimensions=[['desktop',1440,1000],['notebook',1100,800],['mobile',390,844]];
try {
  const context=await browser.newContext({reducedMotion:'reduce',timezoneId:'America/Sao_Paulo'});
  await context.route('**/*',route=>route.request().url().startsWith(root.href)?route.continue():route.abort());
  const page=await context.newPage();page.on('pageerror',e=>errors.push(e.message));
  for(const [stage,url] of [['before',new URL('before-source/index.html',review)],['after',new URL('index.html',root)]]){
    for(const [name,width,height] of dimensions){
      await page.setViewportSize({width,height});await page.goto(url.href);
      await page.waitForFunction(()=>document.documentElement.dataset.ready==='true');
      check(await page.locator('#metric-endpoints').innerText()==='10','Client total changed');
      check(await page.locator('#metric-attention').innerText()==='8','Page attention changed');
      check(await page.locator('#metric-findings').innerText()==='3','Current findings changed');
      check(await page.locator('#metric-coverage').innerText()==='1 / 8','Coverage changed');
      check(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Horizontal overflow');
      const layout=await page.evaluate(()=>({height:document.documentElement.scrollHeight,heading:Math.round(document.querySelector('.page-heading').getBoundingClientRect().height),reference:Math.round(document.querySelector('.context-line').getBoundingClientRect().height)}));
      layouts.push({stage,name,width,height,...layout});
      await page.screenshot({path:fileURLToPath(new URL(`${stage}-${name}-${width}x${height}.png`,output))});
      await page.screenshot({path:fileURLToPath(new URL(`${stage}-${name}-full.png`,output)),fullPage:true});
      if(stage==='after'&&name==='mobile'){
        const touch=await page.locator('button:visible').evaluateAll(nodes=>nodes.map(n=>({text:n.getAttribute('aria-label')??n.textContent.trim(),width:n.getBoundingClientRect().width,height:n.getBoundingClientRect().height})));
        check(touch.every(n=>n.width>=44&&n.height>=44),'Small mobile touch target: '+JSON.stringify(touch.filter(n=>n.width<44||n.height<44)));
        await page.locator('.review-button').first().focus();await page.keyboard.press('Enter');
        check(await page.locator('dialog').evaluate(n=>n.open),'Keyboard activation');
        check(await page.locator('#close-dialog').evaluate(n=>n.getBoundingClientRect().width>=44&&n.getBoundingClientRect().height>=44),'Dialog close target');
        await page.keyboard.press('Escape');check(await page.locator('.review-button').first().evaluate(n=>n===document.activeElement),'Focus restoration');
        check(await page.locator('.review-button').first().evaluate(n=>n.matches(':focus-visible')),'Visible focus');
      }
    }
  }
  // Prove local navigation/filter/client/refresh behaviour remains intact after refinement.
  await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('index.html',root).href);
  await page.locator('[data-filter=findings]').click();check(await page.locator('.priority-row').count()===2,'Findings filter');
  await page.locator('[data-filter=gaps]').click();check(await page.locator('#count-gaps').innerText()==='7','Evidence gaps filter');
  await page.locator('[data-filter=all]').click();await page.locator('#show-more').click();check(await page.locator('.priority-row').count()===8,'Expansion');
  await page.locator('#scope-toggle').click();await page.locator('#client-select').selectOption('beb462c5-1fa7-4a31-9b6b-6919c6ce2e81');
  check(await page.locator('#metric-endpoints').innerText()==='1','Client scope');check(await page.locator('#metric-findings').innerText()==='0','No invented findings');
  check(!(await page.locator('#priority-list').innerText()).includes('TEST-PC'),'Client data mixed');
  await page.locator('#scope-toggle').click();await page.locator('#client-select').selectOption('3fc62a47-be19-4507-b048-cff7b8144021');
  await page.locator('#refresh').click();check(await page.locator('body').evaluate(n=>n.classList.contains('loading')),'Loading state');
  await page.waitForFunction(()=>!document.body.classList.contains('loading'));check(await page.locator('#metric-findings').innerText()==='3','Fixed fixture after refresh');
  const comparisons=[];
  for(const [name,width,height] of dimensions){
    const html=`<!doctype html><html lang="pt-BR"><meta charset="utf-8"><title>Berga Sentinel — ${name}: antes/depois</title><style>body{margin:0;background:#07101e;color:#d9e5f6;font:14px Arial,sans-serif}header{padding:14px 20px;border-bottom:1px solid #33445c}header small{color:#a8bddb;margin-left:15px}.pair{display:grid;grid-template-columns:1fr 1fr;gap:12px;padding:12px}figure{margin:0;min-width:0}figcaption{padding:8px 0;color:#c5d6ed}img{display:block;width:100%;height:auto}</style><header>Berga Sentinel · refinamento do protótipo<small>Mesma fixture · ${width}×${height} · cliente 10 / página 8 / achados 3 / cobertura 1 de 8</small></header><div class="pair"><figure><figcaption>ANTES</figcaption><img src="captures/before-${name}-${width}x${height}.png"></figure><figure><figcaption>DEPOIS</figcaption><img src="captures/after-${name}-${width}x${height}.png"></figure></div></html>`;
    const comparison=new URL(`comparison-${name}.html`,review);await writeFile(comparison,html);
    const reviewWidth=name==='mobile'?816:1464;
    await page.setViewportSize({width:reviewWidth,height:Math.ceil(height*(reviewWidth-36)/2/width)+100});
    await page.goto(comparison.href);await page.locator('img').evaluateAll(async images=>{await Promise.all(images.map(i=>i.decode()));});
    await page.screenshot({path:fileURLToPath(new URL(`comparison-${name}.png`,output)),fullPage:true});comparisons.push(`comparison-${name}.html`);
  }
  check(errors.length===0,'Browser errors');
  const result={schema_version:'berga-prototype-review.v1',checks_passed:checks,fixture_sha256:digest(afterFixture),identical_fixture:true,synthetic_data:true,production_integration:false,page_errors:errors,layouts,comparisons};
  await writeFile(new URL('checks.json',output),JSON.stringify(result,null,2));console.log(JSON.stringify(result));
  await context.close();
} finally {await browser.close();}
