const baseAPIUrl = "http://127.0.0.1:8000";

// Mobile menu toggle functionality
document.getElementById('nav-toggle').addEventListener('click', function () {
    const navMenu = document.getElementById('nav-menu');
    navMenu.classList.toggle('active');

    // Animate hamburger menu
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

// Close mobile menu when clicking on a link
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

const navLogo = document.getElementById('nav-logo');

async function checkServerStatus() {
    try {
        // Set connecting status
        updateServerStatus('connecting');

        // Try to ping your backend server
        const response = await fetch(`${baseAPIUrl}/getip`, {
            method: 'GET',
            timeout: 5000 // 5 second timeout
        });

        if (response.ok) {
            updateServerStatus('online');
        } else {
            updateServerStatus('offline');
        }
    } catch (error) {
        console.error('Server status check failed:', error);
        updateServerStatus('offline');
    }
}

function updateServerStatus(status) {
    // Remove all status classes
    navLogo.classList.remove('status-connecting', 'status-online', 'status-offline');

    // Add the appropriate status class
    navLogo.classList.add(`status-${status}`);

    // Update title attribute for tooltip
    const statusMessages = {
        connecting: 'Checking backend server...',
        online: 'Backend server is online',
        offline: 'Backend server is offline'
    };
    navLogo.title = statusMessages[status];

    // Console log for debugging
    console.log(`Server status: ${status}`);
}

// // Function to fetch user's public IP
// async function fetchUserIP() {
//     const ipElement = document.getElementById('user-ip');
//     const statusLight = document.getElementById('connection-status');

//     // Set loading state
//     ipElement.textContent = 'Loading...';
//     ipElement.className = 'ip-value ip-loading';
//     statusLight.className = 'status-light orange';

//     try {
//         const response = await fetch(`${baseAPIUrl}/getip`);

//         if (!response.ok) {
//             throw new Error(`HTTP error! status: ${response.status}`);
//         }

//         const data = await response.json();

//         // Success - display IP and set green light
//         if (data.ip) {
//             ipElement.textContent = data.ip;
//             ipElement.className = 'ip-value';
//             statusLight.className = 'status-light green';
//         } else {
//             throw new Error('No IP address in response');
//         }

//     } catch (error) {
//         console.error('Error fetching IP:', error);

//         // Error - display error message and set red light
//         ipElement.textContent = 'Unable to fetch IP';
//         ipElement.className = 'ip-value ip-error';
//         statusLight.className = 'status-light red';
//     }
// }

// Define all tasks that will have fixed tables
const tasks = [
    "DNS records",
    "WAF details",
    "Email Provider",
    "DMARC record",
    "DKIM Checker",
    "SPF record",
    "IP History",
    "Subdomain list",
    "Subdomain Takeover check",
    "Check Subdomain CNAMEs",
    "WHOIS lookup",
    "PTR Record",
    "CNAME Record",
    "A record IP information",
    "WWW record IP information",
    "TXT records",
    "CMS detection",
    "Robots.txt",
    "Security.txt",
    "SSL Chain analysis",
    "DNS over HTTPS Status",
    "DNSSEC Check",
    "Security Headers Check",
    "Domain Threat Intel",
    "Other TLDs",
    "Zone Transfer check",
    "Common directories check"
];

let taskId = "";
let taskStatuses = {};
let currentDomain = "";

// Initialize task statuses
tasks.forEach(task => {
    taskStatuses[task] = "waiting";
});

// Add this to your existing window.onload function or create one
window.onload = function () {
    createFixedTables();
    checkServerStatus();
};

// Function to create all fixed tables on page load
function createFixedTables() {
    const resultsContainer = document.getElementById("results");

    // Create task-specific tables (Security summary is already in HTML)
    tasks.forEach(task => {
        const section = createTaskSection(task);
        resultsContainer.appendChild(section);
    });
}

/*function updateProgressBar() {
    // Count completed tasks
    const completed = Object.values(taskStatuses).filter(s => s === 'completed').length;
    const total = tasks.length;
    const percent = Math.round((completed / total) * 100);
    const progressBar = document.getElementById('progress-bar');
    if (progressBar) {
        progressBar.style.width = percent + '%';
    }
}*/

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
        "DNS records": "🌐",
        "WAF details": "🛡️",
        "Email Provider": "📧",
        "DMARC record": "📧",
        "DKIM Checker": "🔐",
        "SPF record": "📮",
        "IP History": "📊",
        "Subdomain list": "🔗",
        "Subdomain Takeover check": "⚠️",
        "Check Subdomain CNAMEs": "🔍",
        "WHOIS lookup": "ℹ️",
        "PTR Record": "📍",
        "CNAME Record": "🔗",
        "A record IP information": "📍",
        "WWW record IP information": "🌍",
        "TXT records": "📝",
        "CMS detection": "🖥️",
        "Robots.txt": "🤖",
        "Security.txt": "🔒",
        "SSL Chain analysis": "🔐",
        "DNS over HTTPS Status": "🔒",
        "DNSSEC Check": "✅",
        "Security Headers Check": "🛡️",
        "Domain Threat Intel": "🕵️",
        "Other TLDs": "⚙️",
        "Zone Transfer check": "🔄",
        "Common directories check": "📁"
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
                <td colspan="5" class="no-data">Enter a domain and click Analyze Domain to see results</td>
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
                <td colspan="2" class="no-data">Enter a domain and click Analyze Domain to see results</td>
            </tr>
            </tbody>
        </table>
                `;
    } else if (taskName === "Other TLDs") {
        // Special case for Domain Threat Intel
        tableWrapper.innerHTML = `
                <table>
            <thead>
            <tr>
                <th>Domain Name</th>
                <th>Status</th>
                <th>IP</th>
            </tr>
            </thead>
            <tbody id="table-body-${safeId}">
            <tr>
                <td colspan="3" class="no-data">Enter a domain and click Analyze Domain to see results</td>
            </tr>
            </tbody>
        </table>
                `;
    }
    else if (taskName === "Common directories check") {
        tableWrapper.innerHTML = `
                <table>
            <thead>
            <tr>
                <th>Directory</th>
                <th>Value</th>
                <th>Status Code</th>
            </tr>
            </thead>
            <tbody id="table-body-${safeId}">
            <tr>
                <td colspan="3" class="no-data">Enter a domain and click Analyze Domain to see results</td>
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
                <td colspan="2" class="no-data">Enter a domain and click Analyze Domain to see results</td>
            </tr>
            </tbody>
        </table>
        `;
    }

    section.appendChild(header);
    section.appendChild(tableWrapper);

    return section;
}

// Update a specific task's table with data
function updateTaskTable(taskName, data) {
    // Map backend task titles to frontend task names if needed
    const taskNameMap = {
        "CMS details": "CMS detection",
        "IP history": "IP History"
    };

    const mappedTaskName = taskNameMap[taskName] || taskName;
    const tableBodyId = `table-body-${mappedTaskName.replace(/\s+/g, '-').toLowerCase()}`;
    const tableBody = document.getElementById(tableBodyId);

    if (!tableBody) {
        console.error(`Table body not found for task: ${mappedTaskName} (ID: ${tableBodyId})`);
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

        // Intelligence logic based on task type and values
        if (mappedTaskName === "Robots.txt" || mappedTaskName === "Security.txt") {
            // Mark 404 Not Found as a warning
            if (item.Value.includes("404") || item.Value.includes("403") || item.Value.includes("Not Found")) {
                valueClass = 'security-warning';
                rowClass = 'security-warning-bg';
                securityIssues = true;
            }
        }

        if (mappedTaskName === "WAF details") {
            // Mark missing WAF as a warning
            if (item.Value.includes("No WAF") || item.Value.includes("Not Detected") || item.Value.toLowerCase() === "none" || item.Value.toLowerCase() === "no" || item.Value.toLowerCase() === "Unable to find WAF") {
                valueClass = 'security-warning';
                rowClass = 'security-warning-bg';
                securityIssues = true;
            } else if (item.Value !== "" && !item.Value.toLowerCase().includes("none")) {
                valueClass = 'security-success';
            }
        }

        if (mappedTaskName === "DMARC record") {
            // Check for missing DMARC or p=none policy
            if (item.Field === "DMARC Record" && (item.Value.includes("No DMARC record found") || item.Value.includes("404") || item.Value.includes("Domain does not exist") || item.Value.includes("DNS lookup failed"))) {
                valueClass = 'security-warning';
                rowClass = 'security-warning-bg';
                securityIssues = true;
            } else if (item.Field === "DMARC Record" && item.Value.includes("quarantine")) {
                valueClass = 'security-warning-mid';
                rowClass = 'security-warning-mid-bg';
                securityIssues = true;
            } else if (item.Field === "DMARC Record" && item.Value.includes("none")) {
                valueClass = 'security-warning';
                rowClass = 'security-warning-bg';
                securityIssues = true;
            }
            else if (item.Field === "DMARC Record" && item.Value.includes("reject")) {
                valueClass = 'security-success';
            }
        }
        // SPF record  
        if (mappedTaskName === "SPF record") {
            if (item.Field == "SPF Record" && item.Value.includes("~all")) {
                valueClass = 'security-warning';
                rowClass = 'security-warning-bg';
                securityIssues = true;
            } else if (item.Field.includes("SPF Record") && item.Value.includes("-all")) {
                valueClass = 'security-success';
            }
            else if (item.Field == "SPF Record" && item.Value.includes("No SPF record found") || item.Value.includes("No TXT records found") || item.Value.includes("Domain does not exist") || item.Value.includes("Error retrieving SPF record")) {
                valueClass = 'security-warning';
                rowClass = 'security-warning-bg';
                securityIssues = true;
            }
        }

        // Common directories check
        if (mappedTaskName === "Common directories check") {
            if (item.Directory == "/.git" && item.Value.includes("Exists")) {
                valueClass = 'security-warning';
                rowClass = 'security-warning-bg';
                securityIssues = true;
            } else if (item.Status_Code === 200) {
                valueClass = 'security-warning-mid';
                rowClass = 'security-warning-mid-bg';
                securityIssues = true;
            } else if (item.Value.includes("Error")) {
                valueClass = 'security-warning-mid';
                rowClass = 'security-warning-mid-bg';
                securityIssues = true;
            }
        }

        if (mappedTaskName === "DNSSEC Check") {
            // DNSSEC not configured
            if (item.Field == "DNSSEC" && item.Value.includes("No DNSSEC records found")) {
                valueClass = 'security-warning';
                rowClass = 'security-warning-bg';
                securityIssues = true;
            } else if (item.Field.includes("DNSSEC") || item.Value.includes("keys found")) {
                valueClass = 'security-success';
            }
        }

        if (mappedTaskName === "DNS over HTTPS Status") {
            // DoH not configured
            if (item.Field.includes("DoH Status") && item.Value.includes("Not Supported")) {
                valueClass = 'security-warning';
                rowClass = 'security-warning-bg';
                securityIssues = true;
            } else if (item.Field.includes("DoH Status") && item.Value.includes("Supported")) {
                valueClass = 'security-success';
            }
        }

        // Add the row with appropriate styling
        if (mappedTaskName === "IP History") {
            row.className = rowClass;
            row.innerHTML = `
                    <td>${item.first_seen}</td>
                    <td>${item.last_seen}</td>
                    <td>${item.organisation}</td>
                    <td>${item.type}</td>
                    <td>${item.ip}</td>
                `;
        } else if (mappedTaskName === "Domain Threat Intel") {
            row.className = rowClass;
            row.innerHTML = `
                    <td>${item.Service}</td>
                    <td><button onclick="window.open('${item.Links}', '_blank')">Open</button></td>
                `;
        } else if (mappedTaskName === "Other TLDs") {
            row.className = rowClass;
            row.innerHTML = `
                    <td>${item.domain_name}</td>
                    <td>${item.Status}</td>
                    <td>${item.IP}</td>
                `;
        } else if (mappedTaskName === "Common directories check") {
            row.className = rowClass;
            row.innerHTML = `
                    <td>${item.Directory}</td>
                    <td>${item.Value}</td>
                    <td>${item.Status_Code}</td>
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

// Update the status badge for a task
function updateTaskStatus(taskName, status) {
    // Map backend task titles to frontend task names if needed
    const taskNameMap = {
        "CMS details": "CMS detection",
        "IP history": "IP History"
    };

    const mappedTaskName = taskNameMap[taskName] || taskName;
    const statusBadgeId = `status-${mappedTaskName.replace(/\s+/g, '-').toLowerCase()}`;
    const statusBadge = document.getElementById(statusBadgeId);
    const retryButtonId = `retry-${mappedTaskName.replace(/\s+/g, '-').toLowerCase()}`;
    const retryButton = document.getElementById(retryButtonId);

    if (!statusBadge) {
        console.error(`Status badge not found for task: ${mappedTaskName} (ID: ${statusBadgeId})`);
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
    //updateProgressBar();
    taskStatuses[mappedTaskName] = status;
}

// Function to retry a failed task
function retryTask(taskName) {
    if (!currentDomain) {
        alert("Please enter a domain first.");
        return;
    }

    const mappedTaskName = taskName === "CMS details" ? "CMS detection" :
        taskName === "IP history" ? "IP History" : taskName;

    // Update the task status to processing
    updateTaskStatus(mappedTaskName, 'processing');

    // Hide retry button
    const retryButtonId = `retry-${mappedTaskName.replace(/\s+/g, '-').toLowerCase()}`;
    const retryButton = document.getElementById(retryButtonId);
    if (retryButton) retryButton.style.display = 'none';

    // Call the API to run the specific task
    fetch(`${baseAPIUrl}/run_task`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            domain: currentDomain,
            task_name: mappedTaskName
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
            updateTaskStatus(data.title, 'completed');
            updateTaskTable(data.title, data.data);
            if (data.data && data.data.length > 0) {
                const hasError = data.data.some(item =>
                    (item.Field && item.Field.toLowerCase().includes('error')) ||
                    (item.Value && item.Value.toLowerCase().includes('error')) ||
                    (item.Value && item.Value.toLowerCase().includes('Failed'))
                );

                if (hasError) {
                    updateTaskStatus(data.title, 'failed');
                }
                else {
                    // Update task status to completed and populate data
                    updateTaskStatus(data.title, 'completed');
                    updateTaskTable(data.title, data.data);
                }
            }
            // Re-generate security summary
            generateSecuritySummary();
        })
        .catch(error => {
            console.error("Error retrying task:", error);
            updateTaskStatus(mappedTaskName, 'failed');
            updateTaskTable(mappedTaskName, [{ Field: "Error", Value: "Task failed: " + error.message }]);
        });
}

function startAnalysis() {
    const domain = document.getElementById("domain").value;
    if (!domain) {
        alert("Please enter a domain.");
        return;
    }

    // Store the current domain for retry functionality
    currentDomain = domain;

    // Reset all tables to pending
    tasks.forEach(task => {
        updateTaskStatus(task, 'pending');
        updateTaskTable(task, [{ Field: "Status", Value: "Waiting for data..." }]);
    });

    // Reset security summary
    document.getElementById("security-summary-status").className = 'status-badge pending';
    document.getElementById("security-summary-status").textContent = 'Analyzing';
    document.getElementById("security-summary-content").innerHTML = '<div class="no-data">Security findings will appear here once analysis is complete...</div>';

    // Show loading indicators
    document.getElementById("loader").style.display = "block";
    document.getElementById("status-indicator").style.display = "flex";
    document.getElementById("status-text").innerText = "Processing...";
    document.getElementById("status-dot").className = "dot processing";

    fetch(`${baseAPIUrl}/start_analysis`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain })
    })
        .then(async response => {
            let data;
            try {
                data = await response.json();
            } catch (e) {
                throw new Error("Invalid server response");
            }
            if (!response.ok || data.error) {
                throw new Error(data.error || "Server error");
            }
            return data;
        })
        .then(data => {
            if (data.task_id) {
                taskId = data.task_id;
                pollStatus();
            }
        })
        .catch(error => {
            showError(error.message || "Failed to connect to analysis server");
        });
}

function pollStatus() {
    fetch(`${baseAPIUrl}/status/${taskId}`)
        .then(response => response.json())
        .then(data => {
            if (data.error) {
                showError(data.error);
                return;
            }

            // Process each result
            data.results.forEach(task => {
                // Check if the data contains error information
                if (task.data && task.data.length > 0) {
                    const hasError = task.data.some(item =>
                        (item.Field && item.Field.toLowerCase().includes('error')) ||
                        (item.Value && item.Value.toLowerCase().includes('error')) ||
                        (item.Value && item.Value.toLowerCase().includes('Failed'))
                    );

                    if (hasError) {
                        updateTaskStatus(task.title, 'failed');
                    }
                    else {
                        // Update task status to completed and populate data
                        updateTaskStatus(task.title, 'completed');
                        updateTaskTable(task.title, task.data);
                    }
                }
                //updateProgressBar();
            });

            // Set in-progress status for tasks that haven't completed yet
            tasks.forEach(task => {
                // If task is still pending but analysis has started, mark it as in-progress
                if (taskStatuses[task] === 'pending') {
                    updateTaskStatus(task, 'processing');
                }
            });

            if (data.status === "processing") {
                setTimeout(pollStatus, 2000); // Poll every 2 second
            } else {
                document.getElementById("loader").style.display = "none";
                document.getElementById("status-dot").className = "dot complete";
                document.getElementById("status-text").innerText = "Analysis Complete";

                // Mark any remaining tasks as failed
                tasks.forEach(task => {
                    if (taskStatuses[task] === 'processing') {
                        updateTaskStatus(task, 'failed');
                        updateTaskTable(task, [{ Field: "Status", Value: "Task failed or timed out" }]);
                    }
                });

                localStorage.setItem("security_summary", JSON.stringify(data.results));
                // Generate security summary when all tasks are done
                if (data.results && data.results.length > 0) {
                    generateSecuritySummary();
                }
            }
        })
        .catch(error => {
            console.error("Error:", error);
            showError("Failed to retrieve analysis results");
        });
}

function showError(message) {
    document.getElementById("loader").style.display = "none";
    document.getElementById("status-dot").className = "dot error";
    document.getElementById("status-text").innerText = "Error";

    // Mark all in-progress tasks as failed
    tasks.forEach(task => {
        if (taskStatuses[task] === 'processing') {
            updateTaskStatus(task, 'failed');
        }
    });

    // Display a general error message
    alert(`Error: ${message}`);
}

// Function to gather all security findings and display them in the summary
function generateSecuritySummary() {
    const summaryContent = document.getElementById('security-summary-content');
    const summaryStatus = document.getElementById('security-summary-status');

    // Collect security issues
    const securityIssues = [];
    const securityPasses = [];

    // Check Robots.txt
    const robotsSection = document.getElementById('table-body-robots.txt');
    if (robotsSection && robotsSection.querySelector('.security-warning')) {
        securityIssues.push('Robots.txt file not found - search engines may index sensitive content');
    } else if (robotsSection && !robotsSection.querySelector('.no-data')) {
        securityPasses.push('Robots.txt properly configured');
    }

    // Check Security.txt
    const securityTxtSection = document.getElementById('table-body-security.txt');
    if (securityTxtSection && securityTxtSection.querySelector('.security-warning')) {
        securityIssues.push('Security.txt file not found - no clear security contact information');
    } else if (securityTxtSection && !securityTxtSection.querySelector('.no-data')) {
        securityPasses.push('Security.txt properly configured');
    }

    // Check WAF
    const wafSection = document.getElementById('table-body-waf-details');
    if (wafSection && wafSection.querySelector('.security-warning')) {
        securityIssues.push('No Web Application Firewall (WAF) detected');
    } else if (wafSection && wafSection.querySelector('.security-success')) {
        securityPasses.push('Web Application Firewall (WAF) is properly configured');
    }

    // Check SPF
    const spfSection = document.getElementById('table-body-spf-details');
    if (wafSection && wafSection.querySelector('.security-warning')) {
        securityIssues.push('No spf record detected');
    } else if (wafSection && wafSection.querySelector('.security-success')) {
        securityPasses.push('SPF record is properly configured');
    }

    // Check DMARC
    const dmarcSection = document.getElementById('table-body-dmarc-record');
    if (dmarcSection && dmarcSection.querySelector('.security-warning')) {
        securityIssues.push('DMARC record missing or policy set to "none" - domain is vulnerable to email spoofing');
    } else if (dmarcSection && dmarcSection.querySelector('.security-warning-mid')) {
        securityIssues.push('DMARC record set to "quarantine" - domain is partially protected, but spoofed emails may still be delivered to recipient\'s spam folders');
    } else if (dmarcSection && dmarcSection.querySelector('.security-success')) {
        securityPasses.push('DMARC policy properly configured');
    }

    // Check SSL
    const sslSection = document.getElementById('table-body-ssl-chain-analysis');
    if (sslSection && sslSection.querySelector('.security-warning')) {
        securityIssues.push('SSL certificate issues detected - check expiration or validity');
    }

    // Check DNSSEC
    const dnssecSection = document.getElementById('table-body-dnssec-check');
    if (dnssecSection && dnssecSection.querySelector('.security-warning')) {
        securityIssues.push('DNSSEC not configured - domain vulnerable to DNS spoofing');
    } else if (dnssecSection && dnssecSection.querySelector('.security-success')) {
        securityPasses.push('DNSSEC properly configured');
    }

    // Check DNS over HTTPS
    const dohSection = document.getElementById('table-body-dns-over-https-status');
    if (dohSection && dohSection.querySelector('.security-warning')) {
        securityIssues.push('DNS over HTTPS not configured - DNS queries may be visible to network observers');
    } else if (dohSection && dohSection.querySelector('.security-success')) {
        securityPasses.push('DNS over HTTPS properly configured');
    }

    // Generate the summary content
    let summaryHTML = '';

    if (securityIssues.length === 0 && securityPasses.length === 0) {
        summaryHTML = '<div class="no-data">No security data available</div>';
        summaryStatus.className = 'status-badge pending';
        summaryStatus.textContent = 'No Data';
    } else {
        const securityScore = Math.max(0, Math.min(100, Math.round(100 * (securityPasses.length / (securityPasses.length + securityIssues.length)))));
        let scoreColor = '#e74c3c'; // Red for bad scores

        if (securityScore >= 80) {
            scoreColor = '#2ecc71'; // Green for good scores
        } else if (securityScore >= 50) {
            scoreColor = '#f39c12'; // Orange for medium scores
        }

        summaryHTML = `
            <div style="padding: 15px;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
                    <div>
                        <h3>Security Score</h3>
                        <div style="font-size: 1.5rem; font-weight: bold; color: ${scoreColor};">${securityScore}/100</div>
                    </div>
                    <div style="width: 80px; height: 80px; border-radius: 50%; background: ${scoreColor}; display: flex; justify-content: center; align-items: center; color: white; font-size: 1.8rem; font-weight: bold;">
                        ${securityScore}%
                    </div>
                </div>
        `;

        if (securityIssues.length > 0) {
            summaryHTML += `
                <div style="margin-bottom: 15px;">
                    <h4 style="color: #e74c3c;">📛 Security Issues Found (${securityIssues.length})</h4>
                    <ul style="list-style-type: none; padding-left: 5px;">
                        ${securityIssues.map(issue => `<li style="margin-bottom: 8px; padding: 5px; background-color: rgba(231, 76, 60, 0.1);">❌ ${issue}</li>`).join('')}
                    </ul>
                </div>
            `;
        }

        if (securityPasses.length > 0) {
            summaryHTML += `
                <div>
                    <h4 style="color: #2ecc71;">✅ Security Passes (${securityPasses.length})</h4>
                    <ul style="list-style-type: none; padding-left: 5px;">
                        ${securityPasses.map(pass => `<li style="margin-bottom: 8px; padding: 5px; background-color: rgba(46, 204, 113, 0.1);">✓ ${pass}</li>`).join('')}
                    </ul>
                </div>
            `;
        }

        summaryHTML += '</div>';

        // Update summary status
        if (securityIssues.length > 0) {
            if (securityScore < 50) {
                summaryStatus.className = 'status-badge failed';
                summaryStatus.textContent = 'High Risk';
            } else {
                summaryStatus.className = 'status-badge in-progress';
                summaryStatus.textContent = 'Moderate Risk';
            }
        } else {
            summaryStatus.className = 'status-badge completed';
            summaryStatus.textContent = 'Secure';
        }
    }

    summaryContent.innerHTML = summaryHTML;

    // Update the security summary section header
    const summaryHeader = document.querySelector('#security-summary-section .section-header');
    if (summaryHeader) {
        if (securityIssues.length > 0) {
            summaryHeader.style.borderLeft = '4px solid var(--error-color)';
        } else if (securityPasses.length > 0) {
            summaryHeader.style.borderLeft = '4px solid var(--success-color)';
        }
    }
}

// test commit to update on server