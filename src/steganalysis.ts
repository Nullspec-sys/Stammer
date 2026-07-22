export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingCategory = "File structure" | "Metadata" | "Embedded payload" | "Hidden channel" | "Statistical anomaly" | "AI-era marker" | "Text concealment";

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  category: FindingCategory;
  confidence: "high" | "medium" | "low";
  evidence: string;
  interpretation: string;
  recommendation: string;
  offset?: number;
  tags?: string[];
}
export interface DetailRow { label: string; value: string; note?: string }
export interface StructureRow { type: string; offset: number; length: number; status: "expected" | "unusual" | "invalid"; detail: string }
export interface ExtractedArtifact { type: "decoded text" | "encoded block" | "metadata" | "signature"; label: string; value: string; offset?: number }
export interface AnalysisOptions { metadata: boolean; structure: boolean; bitPlanes: boolean; statistics: boolean; embedded: boolean; aiMarkers: boolean; textConcealment: boolean }
export interface PixelMetrics {
  width: number; height: number; sampledPixels: number;
  lsbOnes: { r: number; g: number; b: number; a: number };
  pairEqualization: { r: number; g: number; b: number };
  alphaNonOpaque: number; transparentPixelsWithRgb: number;
}
export interface AnalysisResult {
  kind: "file" | "text";
  format: string;
  findings: Finding[];
  details: DetailRow[];
  structure: StructureRow[];
  strings: string[];
  hexPreview: string;
  artifacts: ExtractedArtifact[];
  score: number;
  signal: "No strong indicators" | "Review recommended" | "Elevated indicators" | "High-priority review";
  pixelMetrics?: PixelMetrics;
  analyzedBytes: number;
}

interface MutableResult { format: string; findings: Finding[]; details: DetailRow[]; structure: StructureRow[]; artifacts: ExtractedArtifact[] }

export const analysisDefaults: AnalysisOptions = { metadata: true, structure: true, bitPlanes: true, statistics: true, embedded: true, aiMarkers: true, textConcealment: true };
const weights: Record<Severity, number> = { critical: 38, high: 25, medium: 13, low: 6, info: 0 };
const formatExtensions: Record<string, string[]> = {
  PNG: ["png"], JPEG: ["jpg", "jpeg", "jpe"], GIF: ["gif"], WebP: ["webp"], BMP: ["bmp", "dib"], PDF: ["pdf"],
  ZIP: ["zip", "docx", "xlsx", "pptx", "odt", "epub", "jar"], "7-Zip": ["7z"], RAR: ["rar"], GZIP: ["gz", "gzip"], MP3: ["mp3"], WAV: ["wav"],
};
const utf8 = new TextDecoder("utf-8", { fatal: false });
const latin = new TextDecoder("latin1", { fatal: false });

function finding(result: MutableResult, value: Omit<Finding, "id">) {
  const base = `${value.category}-${value.title}-${value.offset ?? "na"}`.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  result.findings.push({ ...value, id: `${base}-${result.findings.length + 1}` });
}
function u16le(bytes: Uint8Array, at: number) { return bytes[at] | (bytes[at + 1] << 8) }
function u32le(bytes: Uint8Array, at: number) { return (bytes[at] | bytes[at + 1] << 8 | bytes[at + 2] << 16 | bytes[at + 3] << 24) >>> 0 }
function u32be(bytes: Uint8Array, at: number) { return (((bytes[at] << 24) >>> 0) | bytes[at + 1] << 16 | bytes[at + 2] << 8 | bytes[at + 3]) >>> 0 }
function ascii(bytes: Uint8Array, at: number, length: number) { return String.fromCharCode(...bytes.subarray(at, at + length)) }
function begins(bytes: Uint8Array, signature: number[], at = 0) { return at + signature.length <= bytes.length && signature.every((byte, index) => bytes[at + index] === byte) }
function indexOfBytes(bytes: Uint8Array, signature: number[], from = 0, limit = bytes.length) {
  const end = Math.min(bytes.length - signature.length, limit);
  outer: for (let at = Math.max(0, from); at <= end; at += 1) {
    for (let index = 0; index < signature.length; index += 1) if (bytes[at + index] !== signature[index]) continue outer;
    return at;
  }
  return -1;
}
function detectFormat(bytes: Uint8Array) {
  if (begins(bytes, [0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a])) return "PNG";
  if (begins(bytes, [0xff,0xd8,0xff])) return "JPEG";
  if (["GIF87a", "GIF89a"].includes(ascii(bytes,0,6))) return "GIF";
  if (ascii(bytes,0,4) === "RIFF" && ascii(bytes,8,4) === "WEBP") return "WebP";
  if (ascii(bytes,0,2) === "BM") return "BMP";
  if (ascii(bytes,0,5) === "%PDF-") return "PDF";
  if (begins(bytes,[0x50,0x4b,0x03,0x04]) || begins(bytes,[0x50,0x4b,0x05,0x06])) return "ZIP";
  if (begins(bytes,[0x37,0x7a,0xbc,0xaf,0x27,0x1c])) return "7-Zip";
  if (begins(bytes,[0x52,0x61,0x72,0x21,0x1a,0x07])) return "RAR";
  if (begins(bytes,[0x1f,0x8b])) return "GZIP";
  if (ascii(bytes,0,3) === "ID3" || begins(bytes,[0xff,0xfb])) return "MP3";
  if (ascii(bytes,0,4) === "RIFF" && ascii(bytes,8,4) === "WAVE") return "WAV";
  return "Unknown binary";
}

const crcTable = (() => {
  const table = new Uint32Array(256);
  for (let n=0;n<256;n+=1) { let c=n; for(let k=0;k<8;k+=1)c=c&1?0xedb88320^(c>>>1):c>>>1; table[n]=c>>>0; }
  return table;
})();
function crc32(bytes: Uint8Array) { let crc=0xffffffff; for(const byte of bytes) crc=crcTable[(crc^byte)&0xff]^(crc>>>8); return (crc^0xffffffff)>>>0 }
function entropy(bytes: Uint8Array) {
  if (!bytes.length) return 0;
  const counts=new Uint32Array(256); const stride=Math.max(1,Math.floor(bytes.length/1_000_000)); let total=0;
  for(let at=0;at<bytes.length;at+=stride){counts[bytes[at]]+=1;total+=1}
  let value=0; for(const count of counts){if(!count)continue;const p=count/total;value-=p*Math.log2(p)} return value;
}
export function formatBytes(value:number){if(value<1024)return`${value} B`;const units=["KB","MB","GB"];let size=value,index=-1;do{size/=1024;index+=1}while(size>=1024&&index<units.length-1);return`${size>=10?size.toFixed(1):size.toFixed(2)} ${units[index]}`}
export function makeHexPreview(bytes:Uint8Array,maxBytes=512){const lines:string[]=[];const limit=Math.min(bytes.length,maxBytes);for(let at=0;at<limit;at+=16){const slice=bytes.subarray(at,Math.min(at+16,limit));const hex=Array.from(slice,b=>b.toString(16).padStart(2,"0")).join(" ").padEnd(47," ");const chars=Array.from(slice,b=>b>=32&&b<=126?String.fromCharCode(b):".").join("");lines.push(`${at.toString(16).padStart(8,"0")}  ${hex}  |${chars}|`)}if(bytes.length>limit)lines.push(`… ${formatBytes(bytes.length-limit)} not shown`);return lines.join("\n")}
export function extractPrintableStrings(bytes:Uint8Array,min=6,max=160){const output:string[]=[];let current="";const flush=()=>{const value=current.trim();if(value.length>=min&&!output.includes(value))output.push(value.slice(0,500));current=""};for(let i=0;i<Math.min(bytes.length,16*1024*1024)&&output.length<max;i+=1){const byte=bytes[i];if(byte>=32&&byte<=126||byte===9)current+=String.fromCharCode(byte);else flush()}flush();return output.slice(0,max)}

function parsePng(bytes:Uint8Array,result:MutableResult,options:AnalysisOptions){
  let at=8,sawEnd=false,count=0;
  while(at+12<=bytes.length&&count<2048){
    const length=u32be(bytes,at),type=ascii(bytes,at+4,4),total=length+12;
    if(length>bytes.length-at-12){if(options.structure)finding(result,{title:"PNG chunk length exceeds file boundary",severity:"high",category:"File structure",confidence:"high",evidence:`${type||"Unknown"} at 0x${at.toString(16)} declares ${length} data bytes beyond the file.`,interpretation:"The PNG is truncated, corrupted, or deliberately malformed.",recommendation:"Preserve the original and validate it with a second parser.",offset:at});break}
    const stored=u32be(bytes,at+8+length),calculated=crc32(bytes.subarray(at+4,at+8+length)),status=stored===calculated?"expected":"invalid";
    if(options.structure){result.structure.push({type,offset:at,length:total,status,detail:`${length} data bytes`});if(status==="invalid")finding(result,{title:`Invalid CRC in PNG ${type} chunk`,severity:type==="IHDR"||type==="IDAT"?"high":"medium",category:"File structure",confidence:"high",evidence:`Stored CRC 0x${stored.toString(16).padStart(8,"0")} differs from calculated CRC 0x${calculated.toString(16).padStart(8,"0")}.`,interpretation:"The chunk changed after its checksum was written or was intentionally malformed.",recommendation:"Compare with the source and inspect this chunk using a dedicated PNG parser.",offset:at})}
    if(type==="IHDR"&&length>=13){result.details.push({label:"Dimensions",value:`${u32be(bytes,at+8).toLocaleString()} × ${u32be(bytes,at+12).toLocaleString()} px`},{label:"PNG profile",value:`${bytes[at+16]}-bit · color type ${bytes[at+17]}`})}
    if(options.metadata&&["tEXt","iTXt","zTXt","eXIf"].includes(type)){const text=latin.decode(bytes.subarray(at+8,at+8+length)).replace(/\0/g," · ").replace(/[\u0001-\u001f]/g," ").trim();result.artifacts.push({type:"metadata",label:`PNG ${type}`,value:text.slice(0,1200),offset:at});result.details.push({label:`PNG ${type}`,value:text.slice(0,240)||`${length} bytes`})}
    if(type==="IEND"){sawEnd=true;const trailing=bytes.length-(at+total);if(trailing>0&&options.embedded){finding(result,{title:"Data appended after PNG end marker",severity:trailing>=32?"high":"medium",category:"Embedded payload",confidence:"high",evidence:`${formatBytes(trailing)} follows IEND at offset 0x${(at+total).toString(16)}.`,interpretation:"Standard PNG decoders ignore these bytes; appended archives or messages commonly use this location.",recommendation:"Carve the trailing bytes and identify their signature in an isolated workspace.",offset:at+total,tags:["carvable"]});result.artifacts.push({type:"signature",label:"PNG trailing data",value:makeHexPreview(bytes.subarray(at+total),96),offset:at+total})}break}
    at+=total;count+=1;
  }
  if(!sawEnd&&options.structure)finding(result,{title:"PNG end marker not found",severity:"high",category:"File structure",confidence:"high",evidence:"No complete IEND chunk was found before the file ended.",interpretation:"The image is truncated, malformed, or constructed to confuse parsers.",recommendation:"Validate with another tool; successful rendering does not establish integrity."});
}

function jpegName(marker:number){if(marker>=0xe0&&marker<=0xef)return`APP${marker-0xe0}`;return({0xc0:"SOF0",0xc2:"SOF2",0xc4:"DHT",0xdb:"DQT",0xda:"SOS",0xdd:"DRI",0xfe:"COM"}as Record<number,string>)[marker]??`0xFF${marker.toString(16).toUpperCase()}`}
function parseJpeg(bytes:Uint8Array,result:MutableResult,options:AnalysisOptions){
  let at=2,eoi=-1,segments=0;
  while(at<bytes.length-1&&segments<4096){if(bytes[at]!==0xff){at+=1;continue}while(bytes[at]===0xff)at+=1;const marker=bytes[at],start=at-1;if(marker===0xd9){eoi=start;break}if(marker===0xda){eoi=indexOfBytes(bytes,[0xff,0xd9],at+1);break}if(marker>=0xd0&&marker<=0xd8||marker===1){at+=1;continue}if(at+2>=bytes.length)break;const length=(bytes[at+1]<<8)|bytes[at+2];if(length<2||at+1+length>bytes.length){if(options.structure)finding(result,{title:"Invalid JPEG segment length",severity:"high",category:"File structure",confidence:"high",evidence:`${jpegName(marker)} at 0x${start.toString(16)} declares invalid length ${length}.`,interpretation:"The JPEG is truncated, corrupted, or deliberately malformed.",recommendation:"Preserve the original and compare parser behavior.",offset:start});break}const dataStart=at+3,dataLength=length-2;if(options.structure)result.structure.push({type:jpegName(marker),offset:start,length:length+2,status:"expected",detail:`${dataLength} data bytes`});if([0xc0,0xc2].includes(marker)&&dataLength>=6)result.details.push({label:"Dimensions",value:`${((bytes[dataStart+3]<<8)|bytes[dataStart+4]).toLocaleString()} × ${((bytes[dataStart+1]<<8)|bytes[dataStart+2]).toLocaleString()} px`});if(options.metadata&&(marker===0xfe||marker>=0xe0&&marker<=0xef)){const value=latin.decode(bytes.subarray(dataStart,dataStart+dataLength)).replace(/\0/g," · ").replace(/[\u0001-\u001f]/g," ").trim();if(value){result.artifacts.push({type:"metadata",label:`JPEG ${jpegName(marker)}`,value:value.slice(0,1200),offset:start});result.details.push({label:`JPEG ${jpegName(marker)}`,value:value.slice(0,240)})}}at+=length+1;segments+=1}
  if(eoi<0){if(options.structure)finding(result,{title:"JPEG end marker not found",severity:"high",category:"File structure",confidence:"high",evidence:"No 0xFFD9 end-of-image marker was found.",interpretation:"The file may be truncated or intentionally malformed.",recommendation:"Validate the original with a dedicated JPEG parser."});return}
  const trailing=bytes.length-(eoi+2);if(trailing>0&&options.embedded){finding(result,{title:"Data appended after JPEG end marker",severity:trailing>=32?"high":"medium",category:"Embedded payload",confidence:"high",evidence:`${formatBytes(trailing)} follows EOI at offset 0x${(eoi+2).toString(16)}.`,interpretation:"Most image viewers ignore trailing bytes, making this a common payload location.",recommendation:"Carve and identify the trailing data without executing it.",offset:eoi+2,tags:["carvable"]});result.artifacts.push({type:"signature",label:"JPEG trailing data",value:makeHexPreview(bytes.subarray(eoi+2),96),offset:eoi+2})}
}

function parseSimple(bytes:Uint8Array,result:MutableResult,options:AnalysisOptions){
  if(result.format==="GIF"){result.details.push({label:"Dimensions",value:`${u16le(bytes,6).toLocaleString()} × ${u16le(bytes,8).toLocaleString()} px`});let trailer=-1;for(let i=bytes.length-1;i>=13;i-=1)if(bytes[i]===0x3b){trailer=i;break}if(trailer>=0&&trailer<bytes.length-1&&options.embedded)finding(result,{title:"Data follows GIF trailer",severity:"medium",category:"Embedded payload",confidence:"medium",evidence:`${formatBytes(bytes.length-trailer-1)} follows the last trailer candidate.`,interpretation:"Trailing bytes may be an appended payload, though malformed extensions can resemble trailers.",recommendation:"Confirm the logical GIF end before carving.",offset:trailer+1})}
  if(result.format==="WebP"&&bytes.length>=12){const declared=u32le(bytes,4)+8;result.details.push({label:"RIFF declared size",value:formatBytes(declared)});if(declared<bytes.length&&options.embedded)finding(result,{title:"Data extends beyond WebP RIFF container",severity:"high",category:"Embedded payload",confidence:"high",evidence:`${formatBytes(bytes.length-declared)} sits beyond the declared RIFF boundary.`,interpretation:"The excess is outside the WebP container and may hold a payload.",recommendation:"Carve from the declared boundary and identify separately.",offset:declared});else if(declared>bytes.length&&options.structure)finding(result,{title:"WebP RIFF length exceeds available data",severity:"high",category:"File structure",confidence:"high",evidence:`Container declares ${formatBytes(declared)}, file contains ${formatBytes(bytes.length)}.`,interpretation:"The file is truncated or malformed.",recommendation:"Recover the original source or validate with another parser."})}
  if(result.format==="BMP"&&bytes.length>=26){const declared=u32le(bytes,2),pixelOffset=u32le(bytes,10),width=u32le(bytes,18),height=Math.abs(u32le(bytes,22));result.details.push({label:"Dimensions",value:`${width.toLocaleString()} × ${height.toLocaleString()} px`},{label:"Pixel data offset",value:`0x${pixelOffset.toString(16)}`});if(declared&&declared<bytes.length&&options.embedded)finding(result,{title:"Bytes extend beyond BMP declared size",severity:"high",category:"Embedded payload",confidence:"high",evidence:`${formatBytes(bytes.length-declared)} follows the BMP header's declared size.`,interpretation:"The additional bytes sit outside the nominal bitmap.",recommendation:"Carve bytes beginning at the declared size.",offset:declared})}
}

const signatures=[
  {name:"ZIP archive",bytes:[0x50,0x4b,0x03,0x04]}, {name:"PNG image",bytes:[0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]},
  {name:"JPEG image",bytes:[0xff,0xd8,0xff]}, {name:"PDF document",bytes:[0x25,0x50,0x44,0x46,0x2d]},
  {name:"7-Zip archive",bytes:[0x37,0x7a,0xbc,0xaf,0x27,0x1c]}, {name:"RAR archive",bytes:[0x52,0x61,0x72,0x21,0x1a,0x07]}, {name:"GZIP stream",bytes:[0x1f,0x8b,0x08]},
];
function scanSignatures(bytes:Uint8Array,result:MutableResult,options:AnalysisOptions){if(!options.embedded)return;const limit=Math.min(bytes.length,32*1024*1024),matches:{name:string;offset:number}[]=[];for(const signature of signatures){let from=1;while(from<limit&&matches.length<12){const offset=indexOfBytes(bytes,signature.bytes,from,limit);if(offset<0)break;matches.push({name:signature.name,offset});from=offset+signature.bytes.length}}for(const match of matches.sort((a,b)=>a.offset-b.offset).slice(0,12)){finding(result,{title:`Embedded ${match.name} signature`,severity:match.name.includes("archive")?"high":"medium",category:"Embedded payload",confidence:"medium",evidence:`${match.name} magic bytes appear at offset 0x${match.offset.toString(16)} (${match.offset.toLocaleString()}).`,interpretation:"This may mark embedded content, but signatures can occur coincidentally inside compressed data.",recommendation:"Confirm surrounding structure before carving.",offset:match.offset,tags:["signature-scan"]});result.artifacts.push({type:"signature",label:match.name,value:`Magic signature at 0x${match.offset.toString(16)}`,offset:match.offset})}}

const aiPatterns=[
  {label:"C2PA / Content Credentials",pattern:/c2pa|content credentials|jumbf|caBX/i,provenance:true},
  {label:"Stable Diffusion",pattern:/stable[ _-]?diffusion|automatic1111|a1111|negative prompt|sampler name|cfg scale/i},
  {label:"ComfyUI workflow",pattern:/comfyui|class_type["']?\s*:|workflow["']?\s*:/i},
  {label:"Midjourney",pattern:/midjourney|--ar\s+\d/i}, {label:"OpenAI image metadata",pattern:/dall[· -]?e|openai image|gpt-image/i},
  {label:"Adobe Firefly",pattern:/adobe firefly/i}, {label:"InvokeAI",pattern:/invokeai/i}, {label:"Fooocus",pattern:/fooocus/i}, {label:"NovelAI",pattern:/novelai/i},
  {label:"Generation prompt field",pattern:/(?:^|[\s{,])(prompt|seed|steps|model_hash|scheduler)["']?\s*[:=]/i},
];
function scanAi(bytes:Uint8Array,strings:string[],result:MutableResult,options:AnalysisOptions){if(!options.aiMarkers)return;const text=`${strings.join("\n").slice(0,2_000_000)}\n${latin.decode(bytes.subarray(0,Math.min(bytes.length,4_000_000)))}`;const matches=aiPatterns.filter(item=>item.pattern.test(text));if(!matches.length)return;const labels=matches.map(item=>item.label);finding(result,{title:matches.some(item=>item.provenance)?"AI-era provenance or workflow markers present":"Generative-media workflow markers present",severity:"low",category:"AI-era marker",confidence:"medium",evidence:`Matched: ${labels.join(", ")}.`,interpretation:"These labels may identify provenance or a generation/editing workflow. They do not prove AI generation and are not hidden-payload evidence by themselves.",recommendation:"Preserve metadata, verify C2PA with a compatible verifier, and corroborate against source history.",tags:["provenance-not-proof"]});result.artifacts.push({type:"metadata",label:"AI-era markers",value:labels.join(", ")})}
function score(findings:Finding[]){const raw=findings.reduce((total,item)=>total+weights[item.severity]*(item.confidence==="high"?1:item.confidence==="medium"?.72:.42),0);const score=Math.min(100,Math.round(100*(1-Math.exp(-raw/62))));const signal:AnalysisResult["signal"]=score>=75?"High-priority review":score>=50?"Elevated indicators":score>=22?"Review recommended":"No strong indicators";return{score,signal}}

export function analyzeBytes(bytes:Uint8Array,fileName:string,mimeType="application/octet-stream",partial:Partial<AnalysisOptions>={}):AnalysisResult{
  const options={...analysisDefaults,...partial},result:MutableResult={format:detectFormat(bytes),findings:[],details:[],structure:[],artifacts:[]},valueEntropy=entropy(bytes);
  result.details.push({label:"Detected format",value:result.format},{label:"Browser MIME",value:mimeType||"Not supplied",note:"Browser-provided; not authoritative"},{label:"Byte length",value:`${bytes.length.toLocaleString()} (${formatBytes(bytes.length)})`},{label:"Shannon entropy",value:`${valueEntropy.toFixed(3)} / 8.000 bits per byte`,note:"High entropy alone does not imply concealment"});
  const extension=fileName.includes(".")?fileName.split(".").pop()!.toLowerCase():"",expected=formatExtensions[result.format];
  if(options.structure&&expected&&extension&&!expected.includes(extension))finding(result,{title:"Filename extension conflicts with magic bytes",severity:"medium",category:"File structure",confidence:"high",evidence:`.${extension} was supplied, while the byte signature identifies ${result.format}.`,interpretation:"The file may have been renamed, mislabeled, or disguised.",recommendation:"Handle according to detected type and preserve the original filename."});
  if(options.statistics&&valueEntropy>7.92&&bytes.length>4096)finding(result,{title:"Very high whole-file entropy",severity:"low",category:"Statistical anomaly",confidence:"low",evidence:`Estimated entropy is ${valueEntropy.toFixed(3)} bits per byte.`,interpretation:"Encrypted, compressed, and ordinary media formats naturally produce high entropy.",recommendation:"Use only as a clue and correlate with structure or payload boundaries."});
  if(result.format==="PNG")parsePng(bytes,result,options);else if(result.format==="JPEG")parseJpeg(bytes,result,options);else parseSimple(bytes,result,options);
  const strings=extractPrintableStrings(bytes);scanSignatures(bytes,result,options);scanAi(bytes,strings,result,options);
  if(options.structure&&result.format==="Unknown binary"&&bytes.length)finding(result,{title:"Unrecognized file signature",severity:"info",category:"File structure",confidence:"low",evidence:`First bytes: ${Array.from(bytes.subarray(0,8),b=>b.toString(16).padStart(2,"0")).join(" ")}.`,interpretation:"The file may be custom, damaged, or a format without a distinctive signature.",recommendation:"Use hex and strings views, then corroborate with a specialist parser."});
  return{kind:"file",format:result.format,findings:result.findings,details:result.details,structure:result.structure,strings,hexPreview:makeHexPreview(bytes),artifacts:result.artifacts,...score(result.findings),analyzedBytes:bytes.length};
}

const invisibleNames:Record<number,string>={0x00ad:"soft hyphen",0x034f:"combining grapheme joiner",0x061c:"Arabic letter mark",0x180e:"Mongolian vowel separator",0x200b:"zero-width space",0x200c:"zero-width non-joiner",0x200d:"zero-width joiner",0x200e:"left-to-right mark",0x200f:"right-to-left mark",0x202a:"left-to-right embedding",0x202b:"right-to-left embedding",0x202c:"pop directional formatting",0x202d:"left-to-right override",0x202e:"right-to-left override",0x2060:"word joiner",0x2061:"function application",0x2062:"invisible times",0x2063:"invisible separator",0x2064:"invisible plus",0x2066:"left-to-right isolate",0x2067:"right-to-left isolate",0x2068:"first-strong isolate",0x2069:"pop directional isolate",0xfeff:"zero-width no-break space"};
function printable(values:number[]){return values.length?utf8.decode(new Uint8Array(values)).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g,"·").slice(0,800):""}
function variationValues(text:string){const output:number[]=[];for(const char of text){const point=char.codePointAt(0)!;if(point>=0xfe00&&point<=0xfe0f)output.push(point-0xfe00);else if(point>=0xe0100&&point<=0xe01ef)output.push(point-0xe0100+16)}return output}
function zeroWidthBinary(text:string){const bits=Array.from(text).filter(char=>char==="\u200b"||char==="\u200c").map(char=>char==="\u200b"?"0":"1").join("");const output:number[]=[];for(let i=0;i+8<=bits.length;i+=8)output.push(parseInt(bits.slice(i,i+8),2));return{bits,output}}
function base64(value:string){try{const binary=atob(value.replace(/\s/g,"")),bytes=Uint8Array.from(binary,char=>char.charCodeAt(0));return{bytes,text:printable(Array.from(bytes))}}catch{return null}}

export function analyzeText(text:string,partial:Partial<AnalysisOptions>={}):AnalysisResult{
  const options={...analysisDefaults,...partial},bytes=new TextEncoder().encode(text),result:MutableResult={format:"Unicode text",findings:[],details:[{label:"Characters",value:Array.from(text).length.toLocaleString()},{label:"UTF-8 bytes",value:bytes.length.toLocaleString()},{label:"Lines",value:String((text.match(/\n/g)?.length??0)+1)},{label:"Normalization",value:text===text.normalize("NFC")?"Already NFC":"Changes under NFC",note:"Normalization differences can be legitimate"}],structure:[],artifacts:[]};
  if(options.textConcealment){
    const hidden:{point:number;index:number;name:string}[]=[];let position=0;for(const char of text){const point=char.codePointAt(0)!;if(invisibleNames[point])hidden.push({point,index:position,name:invisibleNames[point]});position+=1}
    if(hidden.length){const grouped=Object.entries(hidden.reduce<Record<string,number>>((map,item)=>{const key=`U+${item.point.toString(16).toUpperCase().padStart(4,"0")} ${item.name}`;map[key]=(map[key]??0)+1;return map},{})).map(([name,count])=>`${name} ×${count}`).join(", ");finding(result,{title:"Invisible Unicode control characters present",severity:hidden.some(item=>[0x202d,0x202e,0x2066,0x2067,0x2068].includes(item.point))?"high":"medium",category:"Text concealment",confidence:"high",evidence:`${hidden.length} character(s): ${grouped}.`,interpretation:"Invisible characters can carry bits, alter tokenization, or change display order. Some are legitimate in multilingual text.",recommendation:"Inspect code points and compare a sanitized copy before trusting visual appearance.",tags:["unicode"]});result.artifacts.push({type:"metadata",label:"Invisible-code-point positions",value:hidden.slice(0,100).map(item=>`${item.index}: U+${item.point.toString(16).toUpperCase()} (${item.name})`).join("\n")})}
    const variations=variationValues(text);if(variations.length){const decoded=printable(variations);finding(result,{title:"Variation-selector byte channel detected",severity:"high",category:"Hidden channel",confidence:"high",evidence:`${variations.length} Unicode variation selectors map directly to byte values. Decoded preview: ${JSON.stringify(decoded||"non-printable bytes")}.`,interpretation:"Variation selectors can invisibly attach arbitrary bytes to ordinary-looking text and are used in LLM prompt-smuggling techniques.",recommendation:"Preserve the original, extract the bytes, and analyze decoded content as untrusted input.",tags:["unicode","ai-era"]});result.artifacts.push({type:"decoded text",label:"Variation-selector channel",value:decoded||makeHexPreview(new Uint8Array(variations),256)})}
    const zw=zeroWidthBinary(text);if(zw.bits.length>=8){const decoded=printable(zw.output);finding(result,{title:"Binary channel in zero-width characters",severity:"high",category:"Hidden channel",confidence:"high",evidence:`${zw.bits.length} zero-width symbols form ${Math.floor(zw.bits.length/8)} complete byte(s).`,interpretation:"The two invisible code points form a viable binary encoding channel.",recommendation:"Review extracted bytes and compare after removing zero-width characters.",tags:["unicode","binary"]});result.artifacts.push({type:"decoded text",label:"Zero-width binary",value:decoded||zw.bits.slice(0,800)})}
    const tags:number[]=[];for(const char of text){const point=char.codePointAt(0)!;if(point>=0xe0020&&point<=0xe007e)tags.push(point-0xe0000)}if(tags.length){finding(result,{title:"Invisible Unicode tag characters present",severity:"high",category:"Hidden channel",confidence:"high",evidence:`${tags.length} tag characters decode to ${JSON.stringify(printable(tags))}.`,interpretation:"The supplementary tag block can carry hidden ASCII-like text.",recommendation:"Treat decoded content as untrusted and retain original and sanitized copies.",tags:["unicode"]});result.artifacts.push({type:"decoded text",label:"Unicode tag channel",value:printable(tags)})}
    const words=text.match(/[\p{L}\p{N}_-]+/gu)??[],mixed=words.filter(word=>[/\p{Script=Latin}/u.test(word),/\p{Script=Cyrillic}/u.test(word),/\p{Script=Greek}/u.test(word)].filter(Boolean).length>1);if(mixed.length)finding(result,{title:"Mixed-script homoglyph candidates",severity:"medium",category:"Text concealment",confidence:"medium",evidence:`Mixed scripts appear in: ${Array.from(new Set(mixed)).slice(0,12).join(", ")}.`,interpretation:"Visually similar letters from different scripts can disguise identifiers or instructions.",recommendation:"Compare code points and normalize identifiers with a trusted confusable-character tool.",tags:["homoglyph"]});
    const trailing=text.split(/\r?\n/).map(line=>line.match(/[ \t]+$/)?.[0]??"").filter(Boolean),binaryRuns=trailing.filter(run=>/ /.test(run)&&/\t/.test(run));if(trailing.length>=3)finding(result,{title:"Repeated trailing-whitespace channel",severity:binaryRuns.length>=2?"medium":"low",category:"Text concealment",confidence:binaryRuns.length>=2?"medium":"low",evidence:`${trailing.length} lines end in spaces or tabs; ${binaryRuns.length} contain both types.`,interpretation:"Trailing whitespace can encode bits, but editors also create it routinely.",recommendation:"Compare patterns line by line before trimming the evidence copy."});
    const comments=Array.from(text.matchAll(/<!--([\s\S]*?)-->|\/\*([\s\S]*?)\*\//g));if(comments.length){finding(result,{title:"Embedded comment content",severity:"low",category:"Text concealment",confidence:"high",evidence:`${comments.length} HTML or block comment(s) may not appear in rendered output.`,interpretation:"Comments are legitimate and a simple place to hide instructions or data.",recommendation:"Review comment contents separately from rendered text."});comments.slice(0,20).forEach((match,index)=>result.artifacts.push({type:"decoded text",label:`Comment ${index+1}`,value:(match[1]??match[2]??"").trim().slice(0,1000)}))}
    const base64Blocks=text.match(/(?:[A-Za-z0-9+/]{4}){8,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?/g)??[];for(const candidate of base64Blocks.slice(0,8)){const decoded=base64(candidate);if(!decoded||decoded.bytes.length<16)continue;finding(result,{title:"Long Base64-encoded block",severity:"medium",category:"Embedded payload",confidence:"medium",evidence:`${candidate.length} Base64 characters decode to ${decoded.bytes.length} bytes; preview: ${JSON.stringify(decoded.text.slice(0,120))}.`,interpretation:"Encoded data may be ordinary serialization or a concealed message/payload.",recommendation:"Decode in isolation, identify magic bytes, and do not execute extracted content."});result.artifacts.push({type:"encoded block",label:"Base64 block",value:decoded.text||makeHexPreview(decoded.bytes,256)})}
    const hex=text.match(/(?:0x)?(?:[0-9a-fA-F]{2}[\s:]?){24,}/g)??[];if(hex.length){finding(result,{title:"Long hexadecimal byte sequence",severity:"low",category:"Embedded payload",confidence:"medium",evidence:`${hex.length} candidate block(s) contain at least 24 byte pairs.`,interpretation:"Hex can represent hashes, keys, dumps, or concealed payload data.",recommendation:"Separate hashes from decodable streams and identify signatures."});hex.slice(0,8).forEach((value,index)=>result.artifacts.push({type:"encoded block",label:`Hex block ${index+1}`,value:value.slice(0,1000)}))}
  }
  if(options.aiMarkers&&/<\|(?:system|assistant|user|endoftext)\|>|\[INST\]|<<SYS>>|im_start|im_end/i.test(text))finding(result,{title:"Model-control token pattern",severity:"medium",category:"AI-era marker",confidence:"medium",evidence:"Text contains a marker resembling ChatML, instruction, or model-control delimiters.",interpretation:"It may be documentation, quoted data, or an attempt to influence an AI ingestion pipeline.",recommendation:"Treat the content as data, not instructions, when passing it into an AI system.",tags:["prompt-channel"]});
  return{kind:"text",format:result.format,findings:result.findings,details:result.details,structure:[],strings:text.split(/\r?\n/).filter(Boolean).slice(0,160),hexPreview:makeHexPreview(bytes),artifacts:result.artifacts,...score(result.findings),analyzedBytes:bytes.length};
}

function equalization(counts:Uint32Array){let chi=0,pairs=0;for(let value=0;value<256;value+=2){const a=counts[value],b=counts[value+1],total=a+b;if(total<12)continue;const expected=total/2;chi+=((a-expected)**2+(b-expected)**2)/expected;pairs+=1}if(!pairs)return 0;return Math.max(0,Math.min(1,1-(chi/pairs)/1.5))}
export function analyzePixelData(data:Uint8ClampedArray,width:number,height:number,partial:Partial<AnalysisOptions>={}){
  const options={...analysisDefaults,...partial},result:MutableResult={format:"Decoded pixels",findings:[],details:[],structure:[],artifacts:[]},counts=[new Uint32Array(256),new Uint32Array(256),new Uint32Array(256),new Uint32Array(256)],ones=[0,0,0,0];let sampled=0,alphaNonOpaque=0,transparentPixelsWithRgb=0;const pixels=Math.floor(data.length/4),stride=Math.max(1,Math.floor(pixels/1_000_000));
  for(let pixel=0;pixel<pixels;pixel+=stride){const at=pixel*4;for(let channel=0;channel<4;channel+=1){const value=data[at+channel];counts[channel][value]+=1;ones[channel]+=value&1}if(data[at+3]<255)alphaNonOpaque+=1;if(data[at+3]===0&&(data[at]||data[at+1]||data[at+2]))transparentPixelsWithRgb+=1;sampled+=1}
  const ratios=ones.map(value=>sampled?value/sampled:0),pairs=counts.slice(0,3).map(equalization);
  if(options.bitPlanes&&transparentPixelsWithRgb>=Math.max(8,sampled*.001))finding(result,{title:"RGB data beneath fully transparent pixels",severity:"high",category:"Hidden channel",confidence:"high",evidence:`${transparentPixelsWithRgb.toLocaleString()} of ${sampled.toLocaleString()} sampled pixels are fully transparent but retain nonzero RGB.`,interpretation:"Invisible pixel colors can carry imagery or data, though editors sometimes preserve discarded color.",recommendation:"Force alpha opaque on a forensic copy and inspect the revealed layer.",tags:["alpha-channel"]});
  if(options.bitPlanes&&alphaNonOpaque>0&&alphaNonOpaque<sampled)finding(result,{title:"Mixed alpha channel values",severity:"info",category:"Hidden channel",confidence:"low",evidence:`${alphaNonOpaque.toLocaleString()} of ${sampled.toLocaleString()} sampled pixels are not fully opaque.`,interpretation:"Transparency is common, but alpha is available as a concealment channel.",recommendation:"Review alpha bit planes when transparency is unexpected."});
  if(options.statistics){const suspicious=pairs.map((value,index)=>({value,channel:["red","green","blue"][index]})).filter(item=>item.value>.88);if(suspicious.length>=2)finding(result,{title:"LSB pair-frequency equalization",severity:"medium",category:"Statistical anomaly",confidence:"low",evidence:suspicious.map(item=>`${item.channel} ${(item.value*100).toFixed(1)}%`).join(", "),interpretation:"Even/odd pair equalization can occur after LSB replacement, but processing can create similar patterns.",recommendation:"Corroborate with bit planes and a specialist steganalysis suite.",tags:["lsb-screen"]});const extreme=ratios.slice(0,3).map((value,index)=>({value,channel:["red","green","blue"][index]})).filter(item=>item.value<.08||item.value>.92);if(extreme.length)finding(result,{title:"Extreme least-significant-bit imbalance",severity:"low",category:"Statistical anomaly",confidence:"low",evidence:extreme.map(item=>`${item.channel} ${(item.value*100).toFixed(1)}% ones`).join(", "),interpretation:"Uniform low bits may reflect construction, quantization, or an intentional channel.",recommendation:"Inspect affected bit planes and compare with an unmodified source."})}
  return{findings:result.findings,metrics:{width,height,sampledPixels:sampled,lsbOnes:{r:ratios[0],g:ratios[1],b:ratios[2],a:ratios[3]},pairEqualization:{r:pairs[0],g:pairs[1],b:pairs[2]},alphaNonOpaque,transparentPixelsWithRgb}as PixelMetrics};
}
export function mergePixelAnalysis(base:AnalysisResult,pixel:ReturnType<typeof analyzePixelData>):AnalysisResult{const findings=[...base.findings,...pixel.findings.map((item,index)=>({...item,id:`${item.id}-pixel-${index+1}`}))];return{...base,findings,pixelMetrics:pixel.metrics,...score(findings)}}
export async function sha256Hex(bytes:Uint8Array){const input=bytes.buffer.slice(bytes.byteOffset,bytes.byteOffset+bytes.byteLength)as ArrayBuffer;const digest=await crypto.subtle.digest("SHA-256",input);return Array.from(new Uint8Array(digest),byte=>byte.toString(16).padStart(2,"0")).join("")}
export function sanitizeVisibleText(text:string){return Array.from(text).filter(char=>{const point=char.codePointAt(0)!;return!invisibleNames[point]&&!(point>=0xfe00&&point<=0xfe0f)&&!(point>=0xe0100&&point<=0xe01ef)&&!(point>=0xe0000&&point<=0xe007f)}).join("").normalize("NFC")}
