'use strict';
const BASE=new URL('./',self.registration.scope);
const SCOPE_KEY=encodeURIComponent(BASE.pathname).replace(/%/g,'_');
const CACHE_PREFIX='iphone20promax-'+SCOPE_KEY+'-';
const CACHE=CACHE_PREFIX+'v4-4-1';
const FILES=['./','./index.html','./styles.css','./app.js','./manifest.webmanifest','./icon.svg','./apple-touch-icon.png','./app-icon-512.png'];
const inScope=url=>url.origin===BASE.origin&&url.pathname.startsWith(BASE.pathname);
self.addEventListener('install',event=>event.waitUntil((async()=>{
  const cache=await caches.open(CACHE);
  await cache.addAll(FILES.map(path=>new URL(path,BASE).href));
  await self.skipWaiting();
})()));
self.addEventListener('activate',event=>event.waitUntil((async()=>{
  const keys=await caches.keys();
  await Promise.all(keys.filter(key=>key.startsWith(CACHE_PREFIX)&&key!==CACHE).map(key=>caches.delete(key)));
  await self.clients.claim();
})()));
self.addEventListener('fetch',event=>{
  const req=event.request;
  if(req.method!=='GET')return;
  const url=new URL(req.url);
  if(!inScope(url))return;
  event.respondWith((async()=>{
    const cache=await caches.open(CACHE);
    try{
      const response=await fetch(req);
      if(response&&response.ok&&response.type==='basic')await cache.put(req,response.clone());
      return response;
    }catch(error){
      const cached=await cache.match(req);
      if(cached)return cached;
      throw error;
    }
  })());
});
