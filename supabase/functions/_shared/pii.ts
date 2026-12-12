const encode=(bytes:Uint8Array)=>btoa(String.fromCharCode(...bytes));
function decode(value:string){const binary=atob(value);return Uint8Array.from(binary,c=>c.charCodeAt(0));}
async function encryptionKey(){
 const encoded=Deno.env.get('PII_ENCRYPTION_KEY');if(!encoded)throw new Error('pii_encryption_key_not_configured');
 const raw=decode(encoded);if(raw.length!==32)throw new Error('pii_encryption_key_must_be_32_bytes');
 return crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['encrypt','decrypt']);
}
export async function encryptPrivatePayload(value:unknown){
 const iv=crypto.getRandomValues(new Uint8Array(12));const key=await encryptionKey();
 const clear=new TextEncoder().encode(JSON.stringify(value));
 const ciphertext=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,clear));
 return {ciphertext_b64:encode(ciphertext),nonce_b64:encode(iv),key_version:Deno.env.get('PII_ENCRYPTION_KEY_VERSION')??'v1'};
}
export async function decryptPrivatePayload(ciphertext:string,nonce:string){
 const key=await encryptionKey();const clear=await crypto.subtle.decrypt({name:'AES-GCM',iv:decode(nonce)},key,decode(ciphertext));
 return JSON.parse(new TextDecoder().decode(clear));
}
