const $=s=>document.querySelector(s), all=s=>document.querySelectorAll(s);
all('input.drop').forEach(input=>{
  const zone=document.createElement('div'), text=document.createElement('span');
  zone.className='zone'; text.textContent='Drag and drop here, or click to browse';
  input.before(zone); zone.append(text,input);
  input.onchange=()=>{const f=[...input.files];if(f.length){text.textContent=f.map(x=>`${x.name} (${(x.size/1024).toFixed(1)} KB)`).join(', ');zone.classList.add('filled')}};
  ['dragenter','dragover'].forEach(e=>input.addEventListener(e,()=>zone.classList.add('over')));
  ['dragleave','drop'].forEach(e=>input.addEventListener(e,()=>zone.classList.remove('over')));
});
all('form[enctype]').forEach(f=>f.addEventListener('submit',()=>{const b=f.querySelector('button');b.textContent='Calculating SHA-256…';b.classList.add('busy');b.disabled=true}));
all('[data-copy]').forEach(b=>b.onclick=()=>navigator.clipboard.writeText(b.dataset.copy).then(()=>b.textContent='Copied'));
all('[data-count]').forEach(el=>{const end=+el.dataset.count,start=performance.now();
  const step=t=>{const p=Math.max(0,Math.min(1,(t-start)/700));el.textContent=Math.round(end*p);if(p<1)requestAnimationFrame(step)};requestAnimationFrame(step)});
const theme=$('#theme');
if(theme)theme.onclick=()=>{const d=document.documentElement.dataset;d.theme=d.theme==='dark'?'':'dark';localStorage.theme=d.theme};
const live=$('#live');
if(live){let prev='',latest=0;
  const update=async()=>{const id=++latest;
    const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(live.value));
    if(id!==latest)return;
    const hex=[...new Uint8Array(bytes)].map(b=>b.toString(16).padStart(2,'0')).join(''),out=$('#liveout');
    out.textContent='';let n=0;
    [...hex].forEach((c,i)=>{const s=document.createElement('span');s.textContent=c;if(prev&&prev[i]!==c){s.className='new';n++}out.append(s)});
    $('#livenote').textContent=prev?`${n} of 64 characters changed`:'';prev=hex};
  live.oninput=update;update();}
