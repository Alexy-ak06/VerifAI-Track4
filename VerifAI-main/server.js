require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const path = require('path');
const apiRoutes = require('./routes/apiRoutes');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(bodyParser.json({ limit: '25mb' }));
app.use(express.static(path.join(__dirname, 'public')));

db.initializeDatabase().catch((err) => {
    console.error('[STARTUP] DynamoDB initialization check failed:', err.message);
});

app.use('/api', apiRoutes);

app.listen(PORT, () => {
    console.log(`VerifAI Track 4 Real Paper Matrix online at http://localhost:${PORT}`);
});
