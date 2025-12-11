const baseAPIUrl = "http://127.0.0.1:6000/";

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

// Define all historical tasks
const historicalTasks = [
    "A Record History",
    "AAAA Record History",
    "MX Record History",
    "NS Record History",
    "Historical WHOIS Data"
];

let taskId = "";
let taskStatuses = {};
let currentDomain = "";
let selectedTasks = [];

// Initialize task statuses
historicalTasks.forEach(task => {
    taskStatuses[task] = "waiting";
});

// Get selected tasks based on checkboxes
function getSelectedTasks() {
    const selected = [];
    if (document.getElementById('check-a-record').checked) selected.push('A Record History');
    if (document.getElementById('check-aaaa-record').checked) selected.push('AAAA Record History');
    if (document.getElementById('check-mx-record').checked) selected.push('MX Record History');
    if (document.getElementById('check-ns-record').checked) selected.push('NS Record History');
    if (document.getElementById('check-whois-data').checked) selected.push('Historical WHOIS Data');
    return selected;
}

// Function to create tables only for selected tasks
function createSelectedTables() {
    const resultsContainer = document.getElementById("results");
    resultsContainer.innerHTML = ''; // Clear existing content

    selectedTasks = getSelectedTasks();

    if (selectedTasks.length === 0) {
        resultsContainer.innerHTML = '<div class="no-data">Please select at least one record type to analyze.</div>';
        return;
    }

    // Create task-specific tables only for selected tasks
    selectedTasks.forEach(task => {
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
        "A Record History": "🌐",
        "AAAA Record History": "🌍",
        "MX Record History": "📧",
        "NS Record History": "🏷️",
        "Historical WHOIS Data": "ℹ️"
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

    // Create appropriate table structure based on task type
    if (taskName.includes('A Record') || taskName.includes('AAAA Record')) {
        tableWrapper.innerHTML = `
                    <table>
                        <thead>
                        <tr>
                            <th>Date First Seen</th>
                            <th>Date Last Seen</th>
                            <th>IP Address</th>
                            <th>Organization</th>
                        </tr>
                        </thead>
                        <tbody id="table-body-${safeId}">
                        <tr>
                            <td colspan="4" class="no-data">Enter a domain and click analyze to see results</td>
                        </tr>
                        </tbody>
                    </table>
                `;
    } else if (taskName.includes('MX Record')) {
        tableWrapper.innerHTML = `
                    <table>
                        <thead>
                        <tr>
                            <th>Date First Seen</th>
                            <th>Date Last Seen</th>
                            <th>Mail Server</th>
                            <th>Priority</th>
                            <th>IP Address</th>
                        </tr>
                        </thead>
                        <tbody id="table-body-${safeId}">
                        <tr>
                            <td colspan="5" class="no-data">Enter a domain and click analyze to see results</td>
                        </tr>
                        </tbody>
                    </table>
                `;
    } else if (taskName.includes('NS Record')) {
        tableWrapper.innerHTML = `
                    <table>
                        <thead>
                        <tr>
                            <th>Date First Seen</th>
                            <th>Date Last Seen</th>
                            <th>Name Server</th>
                            <th>Organization</th>
                        </tr>
                        </thead>
                        <tbody id="table-body-${safeId}">
                        <tr>
                            <td colspan="4" class="no-data">Enter a domain and click analyze to see results</td>
                        </tr>
                        </tbody>
                    </table>
                `;
    } else if (taskName.includes('WHOIS')) {
        tableWrapper.innerHTML = `
                    <table>
                        <thead>
                        <tr>
                            <th>Date</th>
                            <th>Field</th>
                            <th>Value</th>
                            <th>Change Type</th>
                        </tr>
                        </thead>
                        <tbody id="table-body-${safeId}">
                        <tr>
                            <td colspan="4" class="no-data">Enter a domain and click analyze to see results</td>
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
    const tableBodyId = `table-body-${taskName.replace(/\s+/g, '-').toLowerCase()}`;
    const tableBody = document.getElementById(tableBodyId);

    if (!tableBody) {
        console.error(`Table body not found for task: ${taskName} (ID: ${tableBodyId})`);
        return;
    }

    tableBody.innerHTML = '';

    if (!data || data.length === 0) {
        let colspan = 4;
        if (taskName.includes('MX Record')) colspan = 5;
        if (taskName.includes('WHOIS')) colspan = 4;

        const row = document.createElement('tr');
        row.innerHTML = `<td colspan="${colspan}" class="no-data">No historical data available</td>`;
        tableBody.appendChild(row);
        return;
    }

    data.forEach(item => {
        const row = document.createElement('tr');

        if (taskName.includes('A Record') || taskName.includes('AAAA Record')) {
            row.innerHTML = `
                        <td>${item.first_seen || 'N/A'}</td>
                        <td>${item.last_seen || 'N/A'}</td>
                        <td>${item.ip || 'N/A'}</td>
                        <td>${item.organization || 'N/A'}</td>
                    `;
        } else if (taskName.includes('MX Record')) {
            row.innerHTML = `
                        <td>${item.first_seen || 'N/A'}</td>
                        <td>${item.last_seen || 'N/A'}</td>
                        <td>${item.mail_server || 'N/A'}</td>
                        <td>${item.priority || 'N/A'}</td>
                        <td>${item.ip || 'N/A'}</td>
                    `;
        } else if (taskName.includes('NS Record')) {
            row.innerHTML = `
                        <td>${item.first_seen || 'N/A'}</td>
                        <td>${item.last_seen || 'N/A'}</td>
                        <td>${item.name_server || 'N/A'}</td>
                        <td>${item.organization || 'N/A'}</td>
                    `;
        } else if (taskName.includes('WHOIS')) {
            row.innerHTML = `
                        <td>${item.date || 'N/A'}</td>
                        <td>${item.field || 'N/A'}</td>
                        <td>${item.value || 'N/A'}</td>
                        <td>${item.change_type || 'N/A'}</td>
                    `;
        }

        tableBody.appendChild(row);
    });
}

// Update the status badge for a task
function updateTaskStatus(taskName, status) {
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
    if (!currentDomain) {
        alert("Please enter a domain first.");
        return;
    }

    // Update the task status to processing
    updateTaskStatus(taskName, 'processing');

    // Hide retry button
    const retryButtonId = `retry-${taskName.replace(/\s+/g, '-').toLowerCase()}`;
    const retryButton = document.getElementById(retryButtonId);
    if (retryButton) retryButton.style.display = 'none';

    // Call the API to run the specific task
    fetch(`${baseAPIUrl}/run_historical_task`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            domain: currentDomain,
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
            updateTaskStatus(data.title, 'completed');
            updateTaskTable(data.title, data.data);
        })
        .catch(error => {
            console.error("Error retrying task:", error);
            updateTaskStatus(taskName, 'failed');
            updateTaskTable(taskName, [{ error: "Task failed: " + error.message }]);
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

    // Create tables for selected tasks
    createSelectedTables();

    if (selectedTasks.length === 0) {
        return;
    }

    // Reset selected tasks to pending
    selectedTasks.forEach(task => {
        updateTaskStatus(task, 'pending');
        updateTaskTable(task, []);
    });

    // Show loading indicators
    document.getElementById("loader").style.display = "block";
    document.getElementById("status-indicator").style.display = "flex";
    document.getElementById("status-text").innerText = "Processing...";
    document.getElementById("status-dot").className = "dot processing";

    // Check if only Historical WHOIS Data is selected
    if (
        selectedTasks.length === 1 &&
        selectedTasks[0] === "Historical WHOIS Data"
    ) {
        fetch(`${baseAPIUrl}/hp/historical_whois_lookup`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ domain: domain })
        })
            .then(response => {
                if (response.status === 400) {
                    throw new Error("Invalid domain");
                }
                if (!response.ok) {
                    throw new Error("Server error");
                }
                return response.json();
            })
            .then(data => {
                // Assume data is an array of WHOIS records
                updateTaskStatus("Historical WHOIS Data", "completed");
                updateTaskTable("Historical WHOIS Data", data.data || []);
                document.getElementById("loader").style.display = "none";
                document.getElementById("status-dot").className = "dot complete";
                document.getElementById("status-text").innerText = "Analysis Complete";
            })
            .catch(error => {
                showError(error.message || "Failed to connect to analysis server");
            });
        return;
    }

    // Otherwise, use the default historical analysis API
    fetch(`${baseAPIUrl}/hp/start_historical_analysis`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            domain: domain,
            selected_tasks: selectedTasks
        })
    })
        .then(response => {
            if (response.status === 400) {
                throw new Error("Invalid domain");
            }
            if (!response.ok) {
                throw new Error("Server error");
            }
            return response.json();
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
    fetch(`${baseAPIUrl}/historical_status/${taskId}`)
        .then(response => response.json())
        .then(data => {
            if (data.error) {
                showError(data.error);
                return;
            }

            // Process each result
            data.results.forEach(task => {
                // Update task status to completed and populate data
                updateTaskStatus(task.title, 'completed');
                updateTaskTable(task.title, task.data);
            });

            // Set in-progress status for tasks that haven't completed yet
            selectedTasks.forEach(task => {
                // If task is still pending but analysis has started, mark it as in-progress
                if (taskStatuses[task] === 'pending') {
                    updateTaskStatus(task, 'processing');
                }
            });

            if (data.status === "processing") {
                setTimeout(pollStatus, 1000); // Poll every second
            } else {
                document.getElementById("loader").style.display = "none";
                document.getElementById("status-dot").className = "dot complete";
                document.getElementById("status-text").innerText = "Analysis Complete";

                // Mark any remaining tasks as failed
                selectedTasks.forEach(task => {
                    if (taskStatuses[task] === 'processing') {
                        updateTaskStatus(task, 'failed');
                        updateTaskTable(task, []);
                    }
                });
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
    selectedTasks.forEach(task => {
        if (taskStatuses[task] === 'processing') {
            updateTaskStatus(task, 'failed');
        }
    });

    // Display a general error message
    alert(`Error: ${message}`);
}

// test commit to update on server