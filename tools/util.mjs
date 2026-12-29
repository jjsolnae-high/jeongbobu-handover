import readline from 'node:readline';
export async function askPassword() {
  if (process.env.SITE_PASSWORD) return process.env.SITE_PASSWORD;
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return await new Promise(res => rl.question('사이트 비밀번호: ', a => { rl.close(); res(a.trim()); }));
}
