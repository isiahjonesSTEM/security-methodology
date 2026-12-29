// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
self.addEventListener('fetch', (event) => {
  event.respondWith(caches.open('all').then(async (cache) => {
    const answer = await fetch(event.request);
    await cache.put(event.request, answer.clone()); // EXPECT JS-BRW-08
    return answer;
  }));
});
