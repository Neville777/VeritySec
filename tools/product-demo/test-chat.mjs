import { chromium } from 'playwright';

const browser = await chromium.launch({ headless: false, args: ['--disable-gpu', '--no-sandbox'] });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1920, height: 1080 }, colorScheme: 'dark' });
const page = await context.newPage();
page.setDefaultTimeout(15000);

// Login
console.log('Logging in...');
await page.goto('https://localhost:8765/app', { waitUntil: 'networkidle' });
await page.waitForTimeout(1500);
const formVisible = await page.locator('#login-form').isVisible({ timeout: 5000 }).catch(() => false);
if (formVisible) {
  await page.fill('#login-username', 'admin');
  await page.fill('#login-password', 'VerityReplay2026!');
  await page.waitForTimeout(500);
  await page.click('#login-form button[type="submit"]');
  await page.waitForTimeout(3000);
  console.log('Logged in');
} else {
  console.log('Already logged in or no form');
}

// Switch to chat
console.log('Switching to chat...');
await page.evaluate(() => { if (typeof switchPage === 'function') switchPage('chat'); });
await page.waitForTimeout(2500);
console.log('On chat page');

// Type and send message
console.log('Typing prompt...');
await page.click('#chat-input').catch(() => {});
await page.type('#chat-input', 'Run an nmap service version scan against localhost and show me what services are running', { delay: 20 });
await page.waitForTimeout(1000);

console.log('Sending message...');
await page.click('#chat-send-btn');
await page.waitForTimeout(2000);

// Open reasoning toggle
console.log('Opening reasoning panel...');
await page.click('#conversation-reasoning-toggle').catch(e => console.log('Toggle click failed:', e.message));
await page.waitForTimeout(3000);

// Wait for response - look for nmap output or a full response
console.log('Waiting for nmap results (up to 3 min)...');
try {
  await page.waitForFunction(
    () => {
      const text = document.body.innerText.toLowerCase();
      return text.includes('nmap done') || text.includes('port') && text.includes('service') && text.includes('open');
    },
    { timeout: 180000, polling: 2000 }
  );
  console.log('SUCCESS: nmap results appeared!');
} catch {
  console.log('TIMEOUT: nmap results did not appear in 3 min');
}

// Check what's on the page
const bodyText = await page.evaluate(() => {
  const msgs = document.querySelectorAll('.message-bubble, .chat-message, .assistant-message, [data-role="assistant"]');
  if (msgs.length > 0) return Array.from(msgs).map(m => m.innerText.substring(0, 500)).join('\n---\n');
  // fallback: look for any substantial text in the chat area
  const chat = document.querySelector('.chat-messages-container, .chat-scroll-container, #chat-messages');
  return chat ? chat.innerText.substring(0, 2000) : 'No chat content found';
});
console.log('\n=== Chat content ===');
console.log(bodyText.substring(0, 2000));

// Take screenshot
await page.screenshot({ path: '/tmp/chat-nmap-test.png', fullPage: false });
console.log('\nScreenshot saved to /tmp/chat-nmap-test.png');

// Keep browser open briefly
await page.waitForTimeout(5000);
await browser.close();
console.log('Done');
