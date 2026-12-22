// Static discovery input for the sample estate.
export function register(app, handlers) {
  app.get('/api/v2/accounts/:id', handlers.account);
  app.get('/api/v2/catalog', handlers.catalog);
  app.get('/api/v2/export', handlers.export);
  app.post('/api/v2/checkout', handlers.checkout);
}
