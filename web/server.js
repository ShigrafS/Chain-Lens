const express = require('express');
const app = express();
const port = process.env.PORT || 3000;

app.use(express.static('public'));

app.get('/api/health', (req, res) => {
    res.json({ ok: true });
});

app.listen(port, () => {
    console.log(`Chain Lens web visualizer listening on port ${port}`);
});
