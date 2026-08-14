const express = require('express');
const { evaluate } = require('./policy');

const app = express();
app.use(express.json());

app.get('/', (_req, res) => {
  res.type('text/plain').send('Corroborate gate is running. POST /corroborate to evaluate a claim.');
});

app.post('/corroborate', (req, res) => {
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const result = evaluate(body);
  res.json(result);
});

app.use((err, _req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(200).json({ verdict: 'invalid', confidence: 'low', corroboratingSources: [] });
  }
  return next(err);
});

const port = process.env.PORT || 3000;

if (require.main === module) {
  app.listen(port, () => {
    console.log(`corroborate listening on port ${port}`);
  });
}

module.exports = app;
