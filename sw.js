// Service Worker for streaming downloads
// Used as a fallback when File System Access API is not available

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

const map = new Map();

self.addEventListener('message', (event) => {
  if (event.data.action === 'stream-download') {
    // Register a new stream for download
    const { filename, streamPort } = event.data;
    // We generate a unique ID for this download
    const id = Math.random().toString(36).slice(2);
    
    map.set(id, { filename, streamPort });
    
    // Tell the client where to redirect to trigger the download
    event.ports[0].postMessage({ downloadUrl: `./download-${id}` });
  }
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  const match = url.pathname.match(/\/download-([a-z0-9]+)$/);
  
  if (match) {
    const id = match[1];
    const data = map.get(id);
    
    if (data) {
      map.delete(id);
      const { filename, streamPort } = data;
      
      const stream = new ReadableStream({
        start(controller) {
          streamPort.onmessage = (event) => {
            if (event.data.action === 'data') {
              controller.enqueue(event.data.chunk);
            } else if (event.data.action === 'end') {
              controller.close();
            } else if (event.data.action === 'error') {
              controller.error(event.data.error);
            }
          };
        }
      });
      
      const headers = new Headers({
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': `attachment; filename="${encodeURIComponent(filename)}"`,
        // We don't know the size in advance for streaming, but if we did we could set Content-Length
        'X-Content-Type-Options': 'nosniff'
      });
      
      event.respondWith(new Response(stream, { headers }));
    }
  }
});
