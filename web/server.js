const express = require('express');
const cors = require('cors');
const multer = require('multer');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const util = require('util');

const execPromise = util.promisify(exec);
const readFilePromise = util.promisify(fs.readFile);
const writeFilePromise = util.promisify(fs.writeFile);
const unlinkPromise = util.promisify(fs.unlink);

const app = express();
const port = process.env.PORT || 3000;

// middleware
app.use(cors());
app.use(express.json({ limit: '2mb' })); // limit JSON body size

// serve static client files (React built bundle)
const clientBuildPath = path.join(__dirname, 'dist');
if (fs.existsSync(clientBuildPath)) {
    app.use(express.static(clientBuildPath));
}

// upload configuration
const upload = multer({
    dest: 'uploads/',
    limits: { fileSize: 150 * 1024 * 1024 } // 150MB limit to allow large block files
});

// create uploads directory if it doesn't exist
if (!fs.existsSync('uploads')) {
    fs.mkdirSync('uploads');
}

// helper to sanitize filename (basic)
function sanitizeFilename(name) {
    if (!name) return "";
    return name.replace(/[^a-zA-Z0-9._-]/g, '');
}

// 4. Concurrency Limit
const MAX_CONCURRENT = 4;
let activeProcesses = 0;

// helper to run CLI
function runChainLensCLI(args) {
    if (activeProcesses >= MAX_CONCURRENT) {
        return Promise.reject(new Error("Server busy: too many concurrent requests"));
    }

    activeProcesses++;
    const cliPath = path.resolve(__dirname, '..');

    return new Promise((resolve, reject) => {
        const { spawn } = require('child_process');

        let pyArgs = ['-m', 'chainlens.cli'];
        if (Array.isArray(args)) {
            pyArgs = pyArgs.concat(args);
        } else {
            pyArgs.push(args); // fallback
        }

        const py = spawn('python', pyArgs, { cwd: cliPath });

        let stdoutData = '';
        let stderrData = '';

        py.stdout.on('data', (data) => {
            stdoutData += data.toString();
        });

        py.stderr.on('data', (data) => {
            stderrData += data.toString();
        });

        const timer = setTimeout(() => {
            py.kill('SIGKILL');
            activeProcesses--;
            reject(new Error("CLI execution timeout"));
        }, 600000); // 10 minutes limit

        py.on('close', (code) => {
            clearTimeout(timer);
            activeProcesses--;

            if (code !== 0) {
                // return payload on failure instead of masking it natively behind node commands
                if (stdoutData.trim().startsWith('{')) {
                    reject(new Error(`CLI Python Error: ${stdoutData.trim()}`));
                } else {
                    reject(new Error(`CLI execution failed with code ${code}. Stderr: ${stderrData.substring(0, 200)} | Stdout: ${stdoutData.substring(0, 200)}`));
                }
                return;
            }

            // success
            if (stderrData) {
                console.warn('CLI Stderr:', stderrData.substring(0, 300));
            }

            if (stdoutData.trim().length > 0 && !pyArgs.includes("--block")) {
                try {
                    JSON.parse(stdoutData.trim());
                } catch (e) {
                    reject(new Error("Invalid JSON from backend"));
                    return;
                }
            }

            resolve(stdoutData);
        });

        py.on('error', (err) => {
            clearTimeout(timer);
            activeProcesses--;
            reject(err);
        });
    });
}

// 1. Health Endpoint
app.get('/api/health', (req, res) => {
    res.json({ ok: true });
});

// 2. Analyze Single Transaction
app.post('/api/analyze', async (req, res) => {
    const { raw_tx, prevouts } = req.body;

    if (!raw_tx) {
        return res.status(400).json({ ok: false, error: "Missing raw_tx" });
    }

    const tempFileName = `fixture_${Date.now()}.json`;
    const tempFilePath = path.join(__dirname, 'uploads', tempFileName);

    try {
        // create temporary fixture file
        const fixtureData = {
            raw_tx: raw_tx,
            prevouts: prevouts || []
        };
        await writeFilePromise(tempFilePath, JSON.stringify(fixtureData));

        // call CLI
        // note: CLI takes fixture path. Relative to project root, fixture is inside web/uploads
        // but we run CLI from project root, so path should be "web/uploads/..."
        const cliInputPath = path.join('web', 'uploads', tempFileName);
        const output = await runChainLensCLI([cliInputPath]);

        // parse output
        let result;
        try {
            result = JSON.parse(output);
        } catch (e) {
            return res.status(500).json({ ok: false, error: "Invalid JSON from backend" });
        }
        res.json(result);

    } catch (error) {
        res.status(500).json({
            ok: false,
            error: "Analysis failed",
            details: error.message
        });
    } finally {
        // cleanup
        if (fs.existsSync(tempFilePath)) {
            fs.unlinkSync(tempFilePath);
        }
    }
});

// global memory store for block parsing jobs
const jobs = new Map();

// polling endpoint for job status
app.get('/api/jobs/:jobId', (req, res) => {
    const jobId = req.params.jobId;
    const job = jobs.get(jobId);

    if (!job) {
        return res.status(404).json({ ok: false, error: "Job not found" });
    }

    if (job.status === 'processing') {
        return res.json({ ok: true, status: 'processing' });
    } else if (job.status === 'failed') {
        return res.status(500).json({ ok: false, error: job.error });
    } else if (job.status === 'completed') {
        res.setHeader('Content-Type', 'application/json');
        return res.sendFile(job.path);
    }
});

// 3. Analyze Block files
app.post('/api/analyze-block', upload.fields([
    { name: 'blk', maxCount: 1 },
    { name: 'rev', maxCount: 1 },
    { name: 'xor', maxCount: 1 }
]), async (req, res) => {

    if (!req.files || !req.files['blk']) {
        return res.status(400).json({ ok: false, error: "Missing block file (blk)" });
    }

    const blkFile = req.files['blk'][0];
    const revFile = req.files['rev'] ? req.files['rev'][0] : null;
    const xorFile = req.files['xor'] ? req.files['xor'][0] : null;

    const getRelPath = (file) => path.join('web', file.path);
    const blkPath = getRelPath(blkFile);
    const revPath = revFile ? getRelPath(revFile) : "";
    const xorPath = xorFile ? getRelPath(xorFile) : "";

    const jobId = Date.now().toString();
    jobs.set(jobId, { status: 'processing' });

    // return jobId immediately so HTTP doesn't timeout
    res.json({ ok: true, jobId });

    // execute CLI in background
    (async () => {
        try {
            const cliArgs = ['--block', blkPath];
            if (revPath || xorPath) {
                cliArgs.push(revPath || ""); // empty string if rev is missing but xor is present
                if (xorPath) cliArgs.push(xorPath);
            }

            const outDir = path.resolve(__dirname, '..', 'out');
            if (!fs.existsSync(outDir)) fs.mkdirSync(outDir);

            const beforeFiles = fs.readdirSync(outDir);

            await runChainLensCLI(cliArgs);

            const afterFiles = fs.readdirSync(outDir);
            const newFiles = afterFiles.filter(f => !beforeFiles.includes(f));

            if (newFiles.length === 0) {
                const files = fs.readdirSync(outDir)
                    .map(file => ({ file, mtime: fs.statSync(path.join(outDir, file)).mtime }))
                    .sort((a, b) => b.mtime - a.mtime);

                if (files.length > 0) {
                    const latest = files[0];
                    jobs.set(jobId, { status: 'completed', path: path.join(outDir, latest.file) });
                } else {
                    throw new Error("No output generated by CLI");
                }
            } else {
                jobs.set(jobId, { status: 'completed', path: path.join(outDir, newFiles[0]) });
            }

        } catch (error) {
            console.error(`Job ${jobId} failed:`, error);
            jobs.set(jobId, { status: 'failed', error: `Block analysis failed: ${error.message}` });
        } finally {
            [blkFile, revFile, xorFile].forEach(f => {
                if (f && fs.existsSync(f.path)) fs.unlinkSync(f.path);
            });
        }
    })();
});

// serve index.html for unknown routes (for React Router if applicable)
if (fs.existsSync(clientBuildPath)) {
    app.get('*', (req, res) => {
        res.sendFile(path.join(clientBuildPath, 'index.html'));
    });
}

// global Error Handler to override Express's default HTML response
app.use((err, req, res, next) => {
    console.error('Express Error:', err);
    if (err instanceof multer.MulterError) {
        if (err.code === 'LIMIT_FILE_SIZE') {
            return res.status(413).json({ ok: false, error: "File too large. Max limit is 150MB." });
        }
        return res.status(400).json({ ok: false, error: `Upload error: ${err.message}` });
    }
    // prevent HTML fallback on any other unexpected error
    res.status(500).json({ ok: false, error: err.message || "Internal Server Error" });
});

const server = app.listen(port, () => {
    console.log(`Server listening on port ${port}`);
});

// increase Express default timeout to 15 minutes (default is 2m)
// this prevents connection drops on massive blocks that natively parse ~150s
server.setTimeout(15 * 60 * 1000);
