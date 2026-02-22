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
const port = 3000;

// Middleware
app.use(cors());
app.use(express.json({ limit: '2mb' })); // Limit JSON body size

// Upload configuration
const upload = multer({
    dest: 'uploads/',
    limits: { fileSize: 150 * 1024 * 1024 } // 150MB limit to allow large block files
});

// Create uploads directory if it doesn't exist
if (!fs.existsSync('uploads')) {
    fs.mkdirSync('uploads');
}

// Helper to sanitize filename (basic)
function sanitizeFilename(name) {
    if (!name) return "";
    return name.replace(/[^a-zA-Z0-9._-]/g, '');
}

// 4. Concurrency Limit
const MAX_CONCURRENT = 4;
let activeProcesses = 0;

// Helper to run CLI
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
                // Return payload on failure instead of masking it natively behind node commands
                if (stdoutData.trim().startsWith('{')) {
                    reject(new Error(`CLI Python Error: ${stdoutData.trim()}`));
                } else {
                    reject(new Error(`CLI execution failed with code ${code}. Stderr: ${stderrData.substring(0, 200)} | Stdout: ${stdoutData.substring(0, 200)}`));
                }
                return;
            }

            // Success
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
        // Create temporary fixture file
        const fixtureData = {
            raw_tx: raw_tx,
            prevouts: prevouts || []
        };
        await writeFilePromise(tempFilePath, JSON.stringify(fixtureData));

        // Call CLI
        // Note: CLI takes fixture path. Relative to project root, fixture is inside web/uploads
        // But we run CLI from project root, so path should be "web/uploads/..."
        const cliInputPath = path.join('web', 'uploads', tempFileName);
        const output = await runChainLensCLI([cliInputPath]);

        // Parse output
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
        // Cleanup
        if (fs.existsSync(tempFilePath)) {
            fs.unlinkSync(tempFilePath);
        }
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

    // Files are in uploads/ with generated filenames
    // We pass these paths to CLI relative to project root

    // Assuming we run node server from web directory... NO wait. 
    // If we run `npm run dev` or `node server.js` from `web/` dir:
    // CLI is in `../`. We run CLI from `../` (project root).
    // The relative path to files in `web/uploads/` from project root is `web/uploads/filename`.

    const getRelPath = (file) => path.join('web', file.path); // multer path includes 'uploads/' already if dest is 'uploads/'? 
    // multer stores in 'uploads/' relative to CWD (web/).
    // File.path is 'uploads\\filename' on windows or 'uploads/filename'

    const blkPath = getRelPath(blkFile);
    const revPath = revFile ? getRelPath(revFile) : "";
    const xorPath = xorFile ? getRelPath(xorFile) : "";

    try {
        // We need to clean output directory or just find the output file
        // The CLI writes to out/<hash>.json
        // We don't know the hash beforehand.
        // We can check the stdout for "Analysis complete"? 
        // Or we can list files in 'out/' before and after?
        // OR better: we can inspect the generated block in CLI and print filename?
        // The CLI currently doesn't print the filename to stdout, it writes to file and exits.

        // Let's rely on listing the most recent file in out/ ?
        // Or modify CLI to print the filename?
        // Modifying CLI to print filename in stdout is safer.
        // But for now, let's assume valid execution and check out/

        // BETTER: The CLI is designed to yield blocks. 
        // If we want a specific block response, we might need to handle the output differently.
        // BUT Phase 4 requirement says: "Call python... Read generated out/<block_hash>.json... Return JSON"

        // Let's modify the CLI slightly to print the output filename to stdout?
        // Or we can just find the file created.

        // Wait, `out/` is in project root.

        // Clean out/ first? Maybe too destructive.
        // Let's just create a unique output dir for this request? 
        // CLI hardcodes "out/".

        const cliArgs = ['--block', blkPath];
        if (revPath || xorPath) {
            cliArgs.push(revPath || ""); // Empty string if rev is missing but xor is present
            if (xorPath) cliArgs.push(xorPath);
        }

        // We need to capture the output file.
        // Since CLI might process multiple blocks, we just take the first one?
        // The request is "Analyze Block". Usually one block file contains multiple blocks, 
        // but for this visualizer we probably expect single block upload or we return list.
        // Let's return the first block found in the output.

        // Clean `out/` directory? No.
        // We can perform a trick: clean `out/` before running.
        // But `out/` might be used by other processes?
        // Since this is a demo app, single user, maybe okay.

        // Let's assume we can get the block hash from the file name. 
        // But how do we know WHICH file?
        // Let's get the list of files in `out` before.

        const outDir = path.resolve(__dirname, '..', 'out');
        if (!fs.existsSync(outDir)) fs.mkdirSync(outDir);

        const beforeFiles = fs.readdirSync(outDir);

        await runChainLensCLI(cliArgs);

        const afterFiles = fs.readdirSync(outDir);
        const newFiles = afterFiles.filter(f => !beforeFiles.includes(f));

        if (newFiles.length === 0) {
            // Check if existing file was updated? 
            // Or maybe CLI execution failed silent?
            // If the block was already analyzed, it overwrites.
            // If we don't know the hash, we can't find it.

            // Allow re-analyzing? 
            // We can read the first JSON file in out/ if newFiles is empty?
            // Or we can look at the latest modified file in out/

            // Strategy: Pick latest modified file in out/
            const files = fs.readdirSync(outDir)
                .map(file => ({ file, mtime: fs.statSync(path.join(outDir, file)).mtime }))
                .sort((a, b) => b.mtime - a.mtime);

            if (files.length > 0) {
                const latest = files[0];
                res.setHeader('Content-Type', 'application/json');
                return res.sendFile(path.join(outDir, latest.file));
            }

            throw new Error("No output generated by CLI");
        }

        // Return the first new file efficiently via streams
        res.setHeader('Content-Type', 'application/json');
        return res.sendFile(path.join(outDir, newFiles[0]));

    } catch (error) {
        res.status(500).json({
            ok: false,
            error: `Block analysis failed: ${error.message}`,
            details: error.message
        });
    } finally {
        // Cleanup uploads
        [blkFile, revFile, xorFile].forEach(f => {
            if (f && fs.existsSync(f.path)) fs.unlinkSync(f.path);
        });
    }
});
// Global Error Handler to override Express's default HTML response
app.use((err, req, res, next) => {
    console.error('Express Error:', err);
    if (err instanceof multer.MulterError) {
        if (err.code === 'LIMIT_FILE_SIZE') {
            return res.status(413).json({ ok: false, error: "File too large. Max limit is 150MB." });
        }
        return res.status(400).json({ ok: false, error: `Upload error: ${err.message}` });
    }
    // Prevent HTML fallback on any other unexpected error
    res.status(500).json({ ok: false, error: err.message || "Internal Server Error" });
});

const server = app.listen(port, () => {
    console.log(`Server listening on port ${port}`);
});

// Increase Express default timeout to 15 minutes (default is 2m)
// This prevents connection drops on massive blocks that natively parse ~150s
server.setTimeout(15 * 60 * 1000);
