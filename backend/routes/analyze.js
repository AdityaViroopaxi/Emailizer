// routes/analyze.js
const express = require('express');
const router = express.Router();
const { parseHeader } = require('../utils/parser');

router.post('/', async (req, res) => {
  try {
    const { headerText = '', bodyText = '' } = req.body;
    if (!headerText || typeof headerText !== 'string') {
      return res.status(400).json({ error: 'headerText required' });
    }
    const analysis = await parseHeader(headerText, bodyText);
    // defensive: ensure arrays exist
    analysis.hops = analysis.hops || [];
    analysis.urls = analysis.urls || [];
    analysis.anomalies = analysis.anomalies || [];
    analysis.dkimSelectors = analysis.dkimSelectors || [];
    analysis.ipTrace = analysis.ipTrace || [];
    analysis.indicators = analysis.indicators || [];
    res.json(analysis);
  } catch (err) {
    console.error('Analyze error', err);
    res.status(500).json({ error: 'Internal Server Error' });
  }
});

module.exports = router;
