// SecureVault For Teams - Client-side JS

function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(() => {
        showToast('Copied to clipboard!');
    }).catch(err => {
        console.error('Copy failed:', err);
    });
}

function showToast(message) {
    const existing = document.querySelector('.toast-notification');
    if (existing) existing.remove();
    
    const toast = document.createElement('div');
    toast.className = 'toast-notification alert alert-success shadow-lg';
    toast.innerHTML = '<span>' + message + '</span>';
    document.body.appendChild(toast);
    
    setTimeout(() => toast.remove(), 2000);
}

// Confirm before destructive actions
function confirmDelete(message) {
    return confirm(message || 'Are you sure you want to delete this?');
}
