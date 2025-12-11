const baseAPIUrl = "http://127.0.0.1:8000";

// Mobile menu toggle
document.getElementById('nav-toggle').addEventListener('click', function () {
    const navMenu = document.getElementById('nav-menu');
    navMenu.classList.toggle('active');
    const spans = this.querySelectorAll('span');
    spans.forEach((span, index) => {
        if (navMenu.classList.contains('active')) {
            if (index === 0) span.style.transform = 'rotate(45deg) translate(5px, 5px)';
            if (index === 1) span.style.opacity = '0';
            if (index === 2) span.style.transform = 'rotate(-45deg) translate(7px, -6px)';
        } else {
            span.style.transform = 'none';
            span.style.opacity = '1';
        }
    });
});

document.querySelectorAll('.nav-link').forEach(link => {
    link.addEventListener('click', () => {
        document.getElementById('nav-menu').classList.remove('active');
        const navToggle = document.getElementById('nav-toggle');
        const spans = navToggle.querySelectorAll('span');
        spans.forEach(span => {
            span.style.transform = 'none';
            span.style.opacity = '1';
        });
    });
});

// Vulnerability test tasks
const vulnTasks = [
    "React2Shell CVE-2025-55182/CVE-2025-66478"
];

let taskId = "";
let taskStatuses = {};
let vulnCurrentDomain = "";

// Initialize task statuses
vulnTasks.forEach(task => {
    taskStatuses[task] = "waiting";
});

window.onload = function () {
    createFixedTables();
};

// Function to create all fixed tables on page load
function createFixedTables() {
    const resultsContainer = document.getElementById("vuln-results");

    // Create task-specific tables (Security summary is already in HTML)
    vulnTasks.forEach(task => {
        const section = createTaskSection(task);
        resultsContainer.appendChild(section);
    });
}

// Create a section for each task
function createTaskSection(taskName) {
    const section = document.createElement('div');
    section.className = 'result-section';
    section.id = `section-${taskName.replace(/\s+/g, '-').toLowerCase()}`;

    const header = document.createElement('div');
    header.className = 'section-header';

    const titleContainer = document.createElement('div');
    titleContainer.style.display = 'flex';
    titleContainer.style.alignItems = 'center';

    const title = document.createElement('h3');

    // Add icons to task titles
    const taskIcons = {
        "Test": "🌐",
    };

    // Set icon and title
    title.textContent = `${taskIcons[taskName] || ""} ${taskName}`;
    titleContainer.appendChild(title);

    // Retry button
    const retryButton = document.createElement('button');
    retryButton.className = 'retry-button';
    retryButton.id = `retry-${taskName.replace(/\s+/g, '-').toLowerCase()}`;
    retryButton.textContent = 'Retry';
    retryButton.onclick = function () { retryTask(taskName); };
    titleContainer.appendChild(retryButton);

    // Status badge
    const status = document.createElement('span');
    status.className = 'status-badge pending';
    status.id = `status-${taskName.replace(/\s+/g, '-').toLowerCase()}`;
    status.textContent = 'Waiting';

    header.appendChild(titleContainer);
    header.appendChild(status);

    const tableWrapper = document.createElement('div');
    tableWrapper.className = 'table-wrapper';
    tableWrapper.id = `table-wrapper-${taskName.replace(/\s+/g, '-').toLowerCase()}`;

    const safeId = taskName.replace(/\s+/g, '-').toLowerCase();

    // Special case for IP History
    if (taskName === "IP History") {
        tableWrapper.innerHTML = `
            <table>
                <thead>
                <tr>
                    <th>First Seen</th>
                    <th>Last Seen</th>
                    <th>Organisation</th>
                    <th>Type</th>
                    <th>IP</th>
                </tr>
                </thead>
                <tbody id="table-body-${safeId}">
                <tr>
                    <td colspan="5" class="no-data">Enter a domain and click Start Scanning to see results</td>
                </tr>
                </tbody>
            </table>
            `;
    } else if (taskName === "Domain Threat Intel") {
        // Special case for Domain Threat Intel
        tableWrapper.innerHTML = `
                <table>
            <thead>
            <tr>
                <th>Service</th>
                <th>Links</th>
            </tr>
            </thead>
            <tbody id="table-body-${safeId}">
            <tr>
                <td colspan="2" class="no-data">Enter a domain and click analyze to see results</td>
            </tr>
            </tbody>
        </table>
                `;
    }
    else {
        // Default table structure
        tableWrapper.innerHTML = `
        <table>
            <thead>
            <tr>
                <th>Field</th>
                <th>Value</th>
            </tr>
            </thead>
            <tbody id="table-body-${safeId}">
            <tr>
                <td colspan="2" class="no-data">Enter a domain and click Start Scanning to see results</td>
            </tr>
            </tbody>
        </table>
        `;
    }

    section.appendChild(header);
    section.appendChild(tableWrapper);

    return section;
}

let VulnCurrentDomain = "";

function startVulnAnalysis() {
    const domain = document.getElementById("vuln-domain").value.trim();
    
    if (!domain) {
        alert("Please enter a domain.");
        return;
    }
    
    vulnCurrentDomain = domain;

    // Reset all sections to pending
    vulnTasks.forEach(task => {
        updateVulnStatus(task, 'pending');
        updateVulnTable(task, []);
    });
    updateVulnSummary('pending', 'Testing in progress...', [], []);

    document.getElementById("vuln-loader").style.display = "block";
    document.getElementById("vuln-status-indicator").style.display = "flex";
    document.getElementById("vuln-status-text").innerText = "Processing...";
    document.getElementById("vuln-status-dot").className = "dot processing";

    // Call backend API
    fetch(`${baseAPIUrl}/vuln/vuln_test`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain })
    })
        .then(response => {
            if (!response.ok) {
                throw new Error("Failed to connect to server");
            }
            return response.json();
        })
        .then(data => {
            if (data.task_id) {
                taskId = data.task_id;
                pollVulnStatus();
            } else {
                throw new Error("No task_id received from server");
            }
        })
        .catch(error => {
            showVulnError(error.message || "Failed to connect to analysis server");
        });
}

function pollVulnStatus() {
    fetch(`${baseAPIUrl}/vuln/status/${taskId}`)
        .then(response => response.json())
        .then(data => {
            if (data.error) {
                showVulnError(data.error);
                return;
            }

            // Process each result
            if (data.results && Array.isArray(data.results)) {
                data.results.forEach(task => {
                    // Update task status to completed and populate data
                    updateVulnStatus(task.title, 'completed');
                    updateVulnTable(task.title, task.data);
                });
            }

            // Set in-progress status for tasks that haven't completed yet
            vulnTasks.forEach(task => {
                // If task is still pending but analysis has started, mark it as in-progress
                if (taskStatuses[task] === 'pending') {
                    updateVulnStatus(task, 'processing');
                }
            });

            if (data.status === "processing") {
                setTimeout(pollVulnStatus, 1000); // Poll every second
            } else {
                document.getElementById("vuln-loader").style.display = "none";
                document.getElementById("vuln-status-dot").className = "dot complete";
                document.getElementById("vuln-status-text").innerText = "Analysis Complete";

                // Mark any remaining tasks as failed
                vulnTasks.forEach(task => {
                    if (taskStatuses[task] === 'processing') {
                        updateVulnStatus(task, 'failed');
                        updateVulnTable(task, [{ Field: "Status", Value: "Task failed or timed out" }]);
                    }
                });

                // Generate security summary when all tasks are done
                if (data.results) {
                    generateVulnSummary(data.results);
                    localStorage.setItem("vuln_security_summary", JSON.stringify(data.results));
                }
            }
        })
        .catch(error => {
            console.error("Poll Error:", error);
            showVulnError("Failed to retrieve analysis results");
        });
}

function showVulnError(message) {
    const loader = document.getElementById("vuln-loader");
    const statusDot = document.getElementById("vuln-status-dot");
    const statusText = document.getElementById("vuln-status-text");
    
    if (loader) loader.style.display = "none";
    if (statusDot) statusDot.className = "dot error";
    if (statusText) statusText.innerText = "Error";

    // Mark all in-progress tasks as failed
    vulnTasks.forEach(task => {
        if (taskStatuses[task] === 'processing') {
            updateVulnStatus(task, 'failed');
        }
    });

    alert(`Error: ${message}`);
}

function updateVulnStatus(taskName, status) {
    const statusBadgeId = `status-${taskName.replace(/\s+/g, '-').toLowerCase()}`;
    const statusBadge = document.getElementById(statusBadgeId);
    const retryButtonId = `retry-${taskName.replace(/\s+/g, '-').toLowerCase()}`;
    const retryButton = document.getElementById(retryButtonId);

    if (!statusBadge) {
        console.error(`Status badge not found for task: ${taskName} (ID: ${statusBadgeId})`);
        return;
    }

    // Remove all existing status classes
    statusBadge.classList.remove('pending', 'in-progress', 'completed', 'failed');

    // Add appropriate class and text based on status
    switch (status) {
        case 'waiting':
            statusBadge.classList.add('pending');
            statusBadge.textContent = 'Waiting';
            if (retryButton) retryButton.style.display = 'none';
            break;
        case 'pending':
            statusBadge.classList.add('pending');
            statusBadge.textContent = 'Pending';
            if (retryButton) retryButton.style.display = 'none';
            break;
        case 'processing':
            statusBadge.classList.add('in-progress');
            statusBadge.textContent = 'In Progress';
            if (retryButton) retryButton.style.display = 'none';
            break;
        case 'completed':
            statusBadge.classList.add('completed');
            statusBadge.textContent = 'Completed';
            if (retryButton) retryButton.style.display = 'none';
            break;
        case 'failed':
            statusBadge.classList.add('failed');
            statusBadge.textContent = 'Failed';
            if (retryButton) retryButton.style.display = 'inline-block';
            break;
    }

    taskStatuses[taskName] = status;
}

// Function to retry a failed task
function retryTask(taskName) {
    if (!vulnCurrentDomain) {
        alert("Please enter a domain first.");
        return;
    }

    // Update the task status to processing
    updateVulnStatus(taskName, 'processing');

    // Hide retry button
    const retryButtonId = `retry-${taskName.replace(/\s+/g, '-').toLowerCase()}`;
    const retryButton = document.getElementById(retryButtonId);
    if (retryButton) retryButton.style.display = 'none';

    // Call the API to run the specific task
    fetch(`${baseAPIUrl}/vuln/run_task`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            domain: vulnCurrentDomain,
            task_name: taskName
        })
    })
        .then(response => {
            if (!response.ok) {
                throw new Error("Failed to run task");
            }
            return response.json();
        })
        .then(data => {
            // Update the task table with the new data
            updateVulnStatus(data.title, 'completed');
            updateVulnTable(data.title, data.data);
        })
        .catch(error => {
            console.error("Error retrying task:", error);
            updateVulnStatus(taskName, 'failed');
            updateVulnTable(taskName, [{ Field: "Error", Value: "Task failed: " + error.message }]);
        });
}

function updateVulnTable(taskName, data) {
    const tableBodyId = `table-body-${taskName.replace(/\s+/g, '-').toLowerCase()}`;
    const tableBody = document.getElementById(tableBodyId);
    
    if (!tableBody) {
        console.error(`Table body not found for task: ${taskName} (ID: ${tableBodyId})`);
        return;
    }

    tableBody.innerHTML = '';

    if (!data || data.length === 0) {
        const row = document.createElement('tr');
        row.innerHTML = '<td colspan="2" class="no-data">No data available</td>';
        tableBody.appendChild(row);
        return;
    }

    // Intelligence rules for specific tasks
    let securityIssues = false;

    data.forEach(item => {
        const row = document.createElement('tr');
        let valueClass = '';
        let rowClass = '';

        if (taskName === "React2Shell CVE-2025-55182/CVE-2025-66478") {
            // Mark missing WAF as a warning
            if (item.Value === true) {
                valueClass = 'security-warning';
                rowClass = 'security-warning-bg';
                securityIssues = true;
            } else if (item.Value === false) {
                valueClass = 'security-success';
            }
        }

        // Add the row with appropriate styling
        if (taskName === "IP History") {
            row.className = rowClass;
            row.innerHTML = `
                <td>${item.first_seen}</td>
                <td>${item.last_seen}</td>
                <td>${item.organisation}</td>
                <td>${item.type}</td>
                <td>${item.ip}</td>
            `;
        } else if (taskName === "Domain Threat Intel") {
            row.className = rowClass;
            row.innerHTML = `
                <td>${item.Service}</td>
                <td><button onclick="window.open('${item.Links}', '_blank')">Open</button></td>
            `;
        }
        else {
            row.className = rowClass;
            row.innerHTML = `
                <td>${item.Field}</td>
                <td class="${valueClass}">${item.Value}</td>
            `;
        }
        tableBody.appendChild(row);
    });
}

function updateVulnSummary(status, message, issues, passes) {
    const summaryContent = document.getElementById('vuln-summary-content');
    const summaryStatus = document.getElementById('vuln-summary-status');
    
    if (!summaryContent || !summaryStatus) {
        console.error("Summary elements not found");
        return;
    }
    
    summaryStatus.className = 'status-badge ' + (status === 'failed' ? 'failed' : status === 'completed' ? 'completed' : 'pending');
    summaryStatus.textContent = status === 'failed' ? 'Failed' : status === 'completed' ? 'Secure' : 'Analyzing';
    
    if (status === 'failed') {
        summaryContent.innerHTML = `<div class="no-data">${message}</div>`;
        return;
    }
    
    let html = '';
    if (issues.length > 0) {
        html += `<div style="margin-bottom: 15px;">
                    <h4 style="color: #e74c3c;">📛 Security Issues Found (${issues.length})</h4>
                    <ul style="list-style-type: none; padding-left: 5px;">
                        ${issues.map(issue => `<li style="margin-bottom: 8px; padding: 5px; background-color: rgba(231, 76, 60, 0.1);">❌ ${issue}</li>`).join('')}
                    </ul>
                </div>`;
    }
    if (passes.length > 0) {
        html += `<div>
                    <h4 style="color: #2ecc71;">✅ Security Passes (${passes.length})</h4>
                    <ul style="list-style-type: none; padding-left: 5px;">
                        ${passes.map(pass => `<li style="margin-bottom: 8px; padding: 5px; background-color: rgba(46, 204, 113, 0.1);">✓ ${pass}</li>`).join('')}
                    </ul>
                </div>`;
    }
    if (!html) html = `<div class="no-data">${message}</div>`;
    summaryContent.innerHTML = html;
}

function generateVulnSummary(data) {
    const issues = [];
    const passes = [];

    // Version
    if (data.version && data.version.length > 0) {
        data.version.forEach(item => {
            if (item.error) {
                issues.push(item.error);
            } else if (item.outdated) {
                issues.push(`WordPress version ${item.version} is outdated`);
            } else {
                passes.push(`WordPress version ${item.version} is up-to-date`);
            }
        });
    }

    // Headers
    if (data.headers && data.headers.length > 0) {
        data.headers.forEach(item => {
            if (item.missing) {
                issues.push(`Missing security header: ${item.header}`);
            } else {
                passes.push(`Header present: ${item.header}`);
            }
        });
    }

    // Admin
    if (data.admin && data.admin.length > 0) {
        data.admin.forEach(item => {
            if (item.visible) {
                issues.push(`Admin panel visible at ${item.url}`);
            } else {
                passes.push(`Admin panel hidden at ${item.url}`);
            }
        });
    }

    // Users
    if (data.users && data.users.length > 0) {
        data.users.forEach(item => {
            if (item.username) {
                issues.push(`Username found: ${item.username}`);
            }
        });
    }

    // XML-RPC
    if (data.xmlrpc && data.xmlrpc.length > 0) {
        data.xmlrpc.forEach(item => {
            if (item.dangerous) {
                issues.push(`Dangerous XML-RPC method enabled: ${item.method}`);
            } else {
                passes.push(`Safe XML-RPC method: ${item.method}`);
            }
        });
    }

    // React2Shell CVE-2025-55182/CVE-2025-66478
    if (data.react2shell && data.react2shell.length > 0) {
        data.react2shell.forEach(item => {
            if (item.vulnerable) {
                issues.push(`React2Shell vulnerability detected: ${item.details}`);
            } else {
                passes.push(`No React2Shell vulnerability detected: ${item.details}`);
            }
        });
    }
    updateVulnSummary('completed', '', issues, passes);
}

// test commit to update on server