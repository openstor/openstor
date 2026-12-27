import crypto from 'node:crypto'
import fs from 'node:fs'
import https from 'node:https'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { crc32 as nodeCrc32 } from 'node:zlib'
import {
  S3Client,
  CreateBucketCommand,
  PutBucketVersioningCommand,
  PutObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  CopyObjectCommand,
  CreateMultipartUploadCommand,
  UploadPartCommand,
  CompleteMultipartUploadCommand,
  ListPartsCommand,
  GetPartCommand,
  ListObjectsV2Command,
  ListObjectVersionsCommand,
  GetObjectAttributesCommand,
  PutObjectLockConfigurationCommand,
  PutObjectRetentionCommand,
  GetObjectRetentionCommand,
} from '@aws-sdk/client-s3'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8'))

function requiredEnv(name) {
  const value = (process.env[name] || '').trim()
  if (!value) {
    console.error(`js-v3: required environment variable ${name} is missing`)
    process.exit(2)
  }
  return value
}

if (process.argv.includes('--version')) {
  console.log(clientVersion())
  process.exit(0)
}

const env = {
  endpoint: requiredEnv('E2E_CLIENT_ENDPOINT').replace(/\/+$/, ''),
  accessKey: requiredEnv('E2E_CLIENT_ACCESS_KEY'),
  secretKey: requiredEnv('E2E_CLIENT_SECRET_KEY'),
  region: requiredEnv('E2E_CLIENT_REGION'),
  topology: requiredEnv('E2E_CLIENT_TOPOLOGY'),
  suite: requiredEnv('E2E_CLIENT_SUITE'),
  prefix: requiredEnv('E2E_CLIENT_PREFIX'),
  results: requiredEnv('E2E_CLIENT_RESULTS'),
  serverCommit: process.env.E2E_SERVER_COMMIT || 'unknown',
}

function clientVersion() {
  const version = JSON.parse(
    fs.readFileSync(path.join(__dirname, 'node_modules/@aws-sdk/client-s3/package.json'), 'utf8'),
  ).version
  return `node-${process.version} @aws-sdk/client-s3@${version}`
}

const client = new S3Client({
  endpoint: env.endpoint,
  region: env.region,
  forcePathStyle: true,
  credentials: { accessKeyId: env.accessKey, secretAccessKey: env.secretKey },
  maxAttempts: 3,
})

const deleteObjectsWireCaptures = []
client.middlewareStack.add(
  (next, context) => async (args) => {
    const request = args.request
    if (context.commandName === 'DeleteObjectsCommand') {
      let body
      if (typeof request.body === 'string') body = Buffer.from(request.body)
      else if (Buffer.isBuffer(request.body)) body = Buffer.from(request.body)
      else if (request.body instanceof Uint8Array) body = Buffer.from(request.body)
      else throw new Error(`unsupported DeleteObjects wire body type ${typeof request.body}`)
      const headers = {}
      for (const [name, value] of Object.entries(request.headers || {})) headers[name.toLowerCase()] = String(value)
      deleteObjectsWireCaptures.push({ body, headers, query: request.query || {}, path: request.path || '' })
    }
    return next(args)
  },
  { step: 'finalizeRequest', name: 'captureDeleteObjectsWire', priority: 'high' },
)

function crc32Base64(buf) {
  const out = Buffer.alloc(4)
  out.writeUInt32BE(nodeCrc32(buf) >>> 0, 0)
  return out.toString('base64')
}

function assertDeleteObjectsWireCaptures() {
  if (deleteObjectsWireCaptures.length === 0) throw new Error('no DeleteObjects wire request captured')
  let headerValue = ''
  for (const capture of deleteObjectsWireCaptures) {
    const value = capture.headers['x-amz-checksum-crc32']
    if (!value) {
      throw new Error(`DeleteObjects omitted x-amz-checksum-crc32 headers=${JSON.stringify(capture.headers)}`)
    }
    const want = crc32Base64(capture.body)
    if (value !== want) throw new Error(`DeleteObjects x-amz-checksum-crc32=${value} want ${want}`)
    headerValue = value
  }
  deleteObjectsWireCaptures.length = 0
  return headerValue
}

const result = {
  client: 'aws-sdk-javascript-v3',
  clientVersion: clientVersion(),
  serverCommit: env.serverCommit,
  endpoint: env.endpoint,
  topology: env.topology,
  suite: env.suite,
  region: env.region,
  startedAt: new Date().toISOString(),
  scenarios: [],
}

function bucketName(suffix) {
  let name = `${env.prefix}-${suffix}`.toLowerCase().replace(/[_.]/g, '-')
  if (name.length > 63) name = name.slice(0, 63)
  return name.replace(/^-+|-+$/g, '')
}

function patternData(size, seed) {
  const data = Buffer.alloc(size)
  for (let i = 0; i < size; i++) {
    data[i] = (i * 31 + seed * 17) % 251
  }
  return data
}

function apiCode(err) {
  return err?.Code || err?.code || err?.name || ''
}

function expectCode(err, ...codes) {
  if (!err) throw new Error(`expected error ${codes.join('/')}, got success`)
  if (!codes.includes(apiCode(err))) {
    throw new Error(`expected error ${codes.join('/')}, got ${apiCode(err)}: ${err.message}`)
  }
}

async function ensureBucket(bucket, versioned = false, lockEnabled = false) {
  try {
    await client.send(
      new CreateBucketCommand({
        Bucket: bucket,
        ObjectLockEnabledForBucket: lockEnabled || undefined,
      }),
    )
  } catch (err) {
    if (!['BucketAlreadyOwnedByYou', 'BucketAlreadyExists'].includes(apiCode(err))) throw err
  }
  if (versioned) {
    await client.send(
      new PutBucketVersioningCommand({
        Bucket: bucket,
        VersioningConfiguration: { Status: 'Enabled' },
      }),
    )
  }
}

async function readBody(body) {
  return Buffer.from(await body.transformToByteArray())
}

async function summarize(stream) {
  const data = await readBody(stream)
  return data
}

const checksumVectors = [
  ['CRC32', 'y/Q5Jg=='],
  ['CRC32C', '4waSgw=='],
  ['CRC64NVME', 'rosUhgp5mIg='],
  ['SHA1', '98O8HYCOBHMq32eZZczDTKeuNEE='],
  ['SHA256', 'FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU='],
]
const multipartDigests = {
  CRC32: '7kxlUA==-1',
  CRC32C: 'pzJFoA==-1',
  CRC64NVME: 'rosUhgp5mIg=',
  SHA1: 'zGcEPHvP9e6lVmvZsfPHT9mlz10=-1',
  SHA256: 'KSsNAHVmgy25S/rmic1w0at3KBH9RLn0nYVQ7p6mpJQ=-1',
}
const defaultMultipartCRC32Digest = 'ePqHnQ==-2'
function checksumField(obj, algorithm) {
  if (!obj) return ''
  const key = {
    CRC32: 'ChecksumCRC32',
    CRC32C: 'ChecksumCRC32C',
    CRC64NVME: 'ChecksumCRC64NVME',
    SHA1: 'ChecksumSHA1',
    SHA256: 'ChecksumSHA256',
    SHA512: 'ChecksumSHA512',
    MD5: 'ChecksumMD5',
  }[algorithm]
  return obj[key] || ''
}
function setPartChecksum(part, algorithm, value) {
  const key = {
    CRC32: 'ChecksumCRC32',
    CRC32C: 'ChecksumCRC32C',
    CRC64NVME: 'ChecksumCRC64NVME',
    SHA1: 'ChecksumSHA1',
    SHA256: 'ChecksumSHA256',
  }[algorithm]
  part[key] = value
}

async function runScenario(name, tags, fn) {
  console.error(`js-v3: running ${name}`)
  const scenario = { name, status: 'passed', tags: tags || [] }
  try {
    const extra = await fn()
    if (extra) {
      if (extra.tags) scenario.tags = [...scenario.tags, ...extra.tags]
      if (extra.details) scenario.details = extra.details
    }
  } catch (err) {
    scenario.status = 'failed'
    scenario.error = err?.stack || String(err)
    console.error(`js-v3: FAILED ${name}: ${err?.message || err}`)
  }
  result.scenarios.push(scenario)
}

async function scenarioDefaultPutGet() {
  const bucket = bucketName('default')
  await ensureBucket(bucket)
  const payload = patternData(1 << 20, 3)
  const put = await client.send(new PutObjectCommand({ Bucket: bucket, Key: 'default.bin', Body: payload }))
  const algo = ['CRC32', 'CRC32C', 'CRC64NVME', 'SHA1', 'SHA256'].find((a) => checksumField(put, a))
  if (!algo) throw new Error('default PutObject returned no checksum field')
  const got = await client.send(new GetObjectCommand({ Bucket: bucket, Key: 'default.bin' }))
  const data = await readBody(got.Body)
  if (!data.equals(payload)) throw new Error('default GetObject payload mismatch')
  const head = await client.send(new HeadObjectCommand({ Bucket: bucket, Key: 'default.bin' }))
  if (head.ContentLength !== payload.length) throw new Error(`HeadObject length ${head.ContentLength}`)
  const tags = []
  if (env.topology === 'fs') tags.push('topology-fs-success')
  if (env.topology === 'single-pool') tags.push('topology-single-pool-success')
  return { tags, details: { defaultAlgorithm: algo, defaultDigest: checksumField(put, algo) } }
}

async function scenarioDefaultMultipart() {
  const bucket = bucketName('default-mp')
  await ensureBucket(bucket)
  const part1 = patternData(5 << 20, 5)
  const part2 = patternData((1 << 20) + 3, 7)
  const payload = Buffer.concat([part1, part2])
  // AWS JavaScript SDK defaults request checksum calculation to CRC32; the
  // initiation declares that same default so the server's S3 default
  // (CRC64NVME when unselected) does not conflict with default part CRCs.
  const created = await client.send(
    new CreateMultipartUploadCommand({ Bucket: bucket, Key: 'default-mp.bin', ChecksumAlgorithm: 'CRC32' }),
  )
  const up1 = await client.send(
    new UploadPartCommand({
      Bucket: bucket,
      Key: 'default-mp.bin',
      UploadId: created.UploadId,
      PartNumber: 1,
      Body: part1,
    }),
  )
  const up2 = await client.send(
    new UploadPartCommand({
      Bucket: bucket,
      Key: 'default-mp.bin',
      UploadId: created.UploadId,
      PartNumber: 2,
      Body: part2,
    }),
  )
  const p1 = { PartNumber: 1, ETag: up1.ETag }
  setPartChecksum(p1, 'CRC32', up1.ChecksumCRC32)
  const p2 = { PartNumber: 2, ETag: up2.ETag }
  setPartChecksum(p2, 'CRC32', up2.ChecksumCRC32)
  const completed = await client.send(
    new CompleteMultipartUploadCommand({
      Bucket: bucket,
      Key: 'default-mp.bin',
      UploadId: created.UploadId,
      MultipartUpload: { Parts: [p1, p2] },
    }),
  )
  if (checksumField(completed, 'CRC32') !== defaultMultipartCRC32Digest) {
    throw new Error(`default multipart completion CRC32=${checksumField(completed, 'CRC32')} want ${defaultMultipartCRC32Digest}`)
  }
  const got = await client.send(new GetObjectCommand({ Bucket: bucket, Key: 'default-mp.bin', ChecksumMode: 'ENABLED' }))
  const data = await readBody(got.Body)
  if (!data.equals(payload)) throw new Error('default multipart payload mismatch')
  if (checksumField(got, 'CRC32') !== defaultMultipartCRC32Digest || got.ChecksumType !== 'COMPOSITE') {
    throw new Error(`default multipart GetObject CRC32=${checksumField(got, 'CRC32')} type=${got.ChecksumType} want ${defaultMultipartCRC32Digest}/COMPOSITE`)
  }
  return {
    details: {
      uploadId: created.UploadId,
      defaultPartAlgorithm: 'CRC32',
      checksumCRC32: checksumField(got, 'CRC32'),
      expectedDigest: defaultMultipartCRC32Digest,
    },
  }
}

async function scenarioResponseValidation() {
  const bucket = bucketName('validation')
  await ensureBucket(bucket)
  const payload = patternData((2 << 20) + 9, 11)
  const put = await client.send(
    new PutObjectCommand({ Bucket: bucket, Key: 'validate.bin', Body: payload, ChecksumAlgorithm: 'SHA256' }),
  )
  const digest = checksumField(put, 'SHA256')
  if (!digest) throw new Error('validated PutObject missing SHA256')
  const got = await client.send(new GetObjectCommand({ Bucket: bucket, Key: 'validate.bin', ChecksumMode: 'ENABLED' }))
  const data = await readBody(got.Body)
  if (!data.equals(payload)) throw new Error('validated GetObject payload mismatch')
  if (checksumField(got, 'SHA256') !== digest) throw new Error('validated GetObject checksum mismatch')
  const head = await client.send(new HeadObjectCommand({ Bucket: bucket, Key: 'validate.bin', ChecksumMode: 'ENABLED' }))
  if (head.ChecksumSHA256 !== digest) throw new Error('validated HeadObject checksum mismatch')
  return { details: { algorithm: 'SHA256', digest } }
}

async function scenarioListings() {
  const bucket = bucketName('list')
  await ensureBucket(bucket, env.topology !== 'fs')
  for (let i = 0; i < 2; i++) {
    await client.send(
      new PutObjectCommand({
        Bucket: bucket,
        Key: `list/${i}.txt`,
        Body: patternData(1024 + i, i + 1),
        ChecksumAlgorithm: 'CRC32',
      }),
    )
  }
  const keys = new Set()
  let token
  let sawChecksum = false
  for (let page = 0; page < 5; page++) {
    const input = { Bucket: bucket, Prefix: 'list/', MaxKeys: 1 }
    if (token) input.ContinuationToken = token
    const out = await client.send(new ListObjectsV2Command(input))
    for (const obj of out.Contents || []) {
      keys.add(obj.Key)
      if ((obj.ChecksumAlgorithm || []).length && obj.ChecksumType) sawChecksum = true
    }
    if (!out.IsTruncated) break
    token = out.NextContinuationToken
    if (!token) throw new Error('ListObjectsV2 truncated without token')
  }
  if (keys.size !== 2 || !sawChecksum) throw new Error(`ListObjectsV2 keys=${[...keys]} checksum=${sawChecksum}`)
  if (env.topology === 'fs') {
    let err
    try {
      await client.send(new ListObjectVersionsCommand({ Bucket: bucket, Prefix: 'list/' }))
    } catch (e) {
      err = e
    }
    if (apiCode(err) !== 'NotImplemented') {
      throw new Error(`FS ListObjectVersions expected NotImplemented, got ${apiCode(err)}`)
    }
    return { details: { objects: keys.size, versionsUnsupported: 'NotImplemented' } }
  }
  const versions = await client.send(new ListObjectVersionsCommand({ Bucket: bucket, Prefix: 'list/' }))
  if ((versions.Versions || []).length < 2) throw new Error('ListObjectVersions missing fixture versions')
  return { details: { objects: keys.size, versions: versions.Versions.length } }
}

async function scenarioAttributes() {
  const bucket = bucketName('attributes')
  await ensureBucket(bucket)
  const payload = Buffer.from('123456789')
  const put = await client.send(
    new PutObjectCommand({ Bucket: bucket, Key: 'single.bin', Body: payload, ChecksumAlgorithm: 'SHA256' }),
  )
  const digest = checksumField(put, 'SHA256')
  const attrs = await client.send(
    new GetObjectAttributesCommand({
      Bucket: bucket,
      Key: 'single.bin',
      ObjectAttributes: ['ETag', 'Checksum', 'ObjectSize', 'StorageClass'],
    }),
  )
  if (!attrs.ETag || attrs.ObjectSize !== payload.length || attrs.Checksum?.ChecksumSHA256 !== digest) {
    throw new Error(`single attributes mismatch: ${JSON.stringify(attrs)}`)
  }
  const part1 = patternData(5 << 20, 13)
  const part2 = patternData(17, 15)
  const all = Buffer.concat([part1, part2])
  const created = await client.send(
    new CreateMultipartUploadCommand({ Bucket: bucket, Key: 'multi.bin', ChecksumAlgorithm: 'CRC64NVME' }),
  )
  const up1 = await client.send(
    new UploadPartCommand({
      Bucket: bucket,
      Key: 'multi.bin',
      UploadId: created.UploadId,
      PartNumber: 1,
      Body: part1,
      ChecksumAlgorithm: 'CRC64NVME',
    }),
  )
  const up2 = await client.send(
    new UploadPartCommand({
      Bucket: bucket,
      Key: 'multi.bin',
      UploadId: created.UploadId,
      PartNumber: 2,
      Body: part2,
      ChecksumAlgorithm: 'CRC64NVME',
    }),
  )
  const complete = await client.send(
    new CompleteMultipartUploadCommand({
      Bucket: bucket,
      Key: 'multi.bin',
      UploadId: created.UploadId,
      MultipartUpload: {
        Parts: [
          { PartNumber: 1, ETag: up1.ETag, ChecksumCRC64NVME: up1.ChecksumCRC64NVME },
          { PartNumber: 2, ETag: up2.ETag, ChecksumCRC64NVME: up2.ChecksumCRC64NVME },
        ],
      },
    }),
  )
  const got = await client.send(new GetObjectCommand({ Bucket: bucket, Key: 'multi.bin' }))
  if (!(await readBody(got.Body)).equals(all)) throw new Error('multipart attributes object mismatch')
  const mattrs = await client.send(
    new GetObjectAttributesCommand({
      Bucket: bucket,
      Key: 'multi.bin',
      ObjectAttributes: ['ETag', 'Checksum', 'ObjectParts', 'ObjectSize'],
    }),
  )
  if (
    mattrs.ObjectParts?.TotalPartsCount !== 2 ||
    mattrs.ObjectParts?.Parts?.length !== 2 ||
    mattrs.ObjectSize !== all.length ||
    mattrs.Checksum?.ChecksumCRC64NVME !== complete.ChecksumCRC64NVME
  ) {
    throw new Error(`multipart attributes mismatch: ${JSON.stringify(mattrs)}`)
  }
  return { details: { multipartDigest: complete.ChecksumCRC64NVME } }
}

async function scenarioGetPart() {
  const bucket = bucketName('getpart')
  await ensureBucket(bucket)
  const part1 = patternData(5 << 20, 21)
  const part2 = patternData(23, 22)
  const created = await client.send(
    new CreateMultipartUploadCommand({ Bucket: bucket, Key: 'part-object', ChecksumAlgorithm: 'SHA256' }),
  )
  const up1 = await client.send(
    new UploadPartCommand({
      Bucket: bucket,
      Key: 'part-object',
      UploadId: created.UploadId,
      PartNumber: 1,
      Body: part1,
      ChecksumAlgorithm: 'SHA256',
    }),
  )
  const up2 = await client.send(
    new UploadPartCommand({
      Bucket: bucket,
      Key: 'part-object',
      UploadId: created.UploadId,
      PartNumber: 2,
      Body: part2,
      ChecksumAlgorithm: 'SHA256',
    }),
  )
  const inProg = await client.send(
    new GetPartCommand({
      Bucket: bucket,
      Key: 'part-object',
      UploadId: created.UploadId,
      PartNumber: 1,
      ChecksumMode: 'ENABLED',
    }),
  )
  if (!(await readBody(inProg.Body)).equals(part1) || inProg.MultipartUploadStatus !== 'IN_PROGRESS') {
    throw new Error('in-progress GetPart mismatch')
  }
  if (checksumField(inProg, 'SHA256') !== up1.ChecksumSHA256) throw new Error('in-progress GetPart checksum mismatch')
  await client.send(
    new CompleteMultipartUploadCommand({
      Bucket: bucket,
      Key: 'part-object',
      UploadId: created.UploadId,
      MultipartUpload: {
        Parts: [
          { PartNumber: 1, ETag: up1.ETag, ChecksumSHA256: up1.ChecksumSHA256 },
          { PartNumber: 2, ETag: up2.ETag, ChecksumSHA256: up2.ChecksumSHA256 },
        ],
      },
    }),
  )
  const done = await client.send(
    new GetPartCommand({
      Bucket: bucket,
      Key: 'part-object',
      UploadId: created.UploadId,
      PartNumber: 2,
      ChecksumMode: 'ENABLED',
    }),
  )
  if (!(await readBody(done.Body)).equals(part2) || done.MultipartUploadStatus !== 'COMPLETED') {
    throw new Error('completed GetPart mismatch')
  }
  if (checksumField(done, 'SHA256') !== up2.ChecksumSHA256) throw new Error('completed GetPart checksum mismatch')
  let missingPartErr
  try {
    await client.send(
      new GetPartCommand({
        Bucket: bucket,
        Key: 'part-object',
        UploadId: created.UploadId,
        PartNumber: 9,
      }),
    )
  } catch (err) {
    missingPartErr = err
  }
  if (apiCode(missingPartErr) !== 'NoSuchPart') throw new Error(`missing part GetPart expected NoSuchPart, got ${apiCode(missingPartErr)}`)
  return { details: { part1Bytes: part1.length, part2Bytes: part2.length } }
}

async function scenarioAlgorithmsStandard() {
  const bucket = bucketName('algorithms')
  await ensureBucket(bucket)
  const payload = Buffer.from('123456789')
  const tags = ['algorithms-standard']
  for (const [algorithm, digest] of checksumVectors) {
    const key = `ordinary-${algorithm.toLowerCase()}`
    const put = await client.send(
      new PutObjectCommand({ Bucket: bucket, Key: key, Body: payload, ChecksumAlgorithm: algorithm }),
    )
    if (checksumField(put, algorithm) !== digest) {
      throw new Error(`${algorithm} PutObject digest ${checksumField(put, algorithm)} want ${digest}`)
    }
    const got = await client.send(new GetObjectCommand({ Bucket: bucket, Key: key, ChecksumMode: 'ENABLED' }))
    if (!(await readBody(got.Body)).equals(payload) || checksumField(got, algorithm) !== digest) {
      throw new Error(`${algorithm} GetObject digest mismatch`)
    }
    tags.push(`js-algo-ordinary:${algorithm}`)
    const created = await client.send(
      new CreateMultipartUploadCommand({
        Bucket: bucket,
        Key: `multipart-${algorithm.toLowerCase()}`,
        ChecksumAlgorithm: algorithm,
      }),
    )
    const part = await client.send(
      new UploadPartCommand({
        Bucket: bucket,
        Key: `multipart-${algorithm.toLowerCase()}`,
        UploadId: created.UploadId,
        PartNumber: 1,
        Body: payload,
        ChecksumAlgorithm: algorithm,
      }),
    )
    if (checksumField(part, algorithm) !== digest) {
      throw new Error(`${algorithm} UploadPart digest ${checksumField(part, algorithm)} want ${digest}`)
    }
    const completedPart = { PartNumber: 1, ETag: part.ETag }
    setPartChecksum(completedPart, algorithm, digest)
    const completedMp = await client.send(
      new CompleteMultipartUploadCommand({
        Bucket: bucket,
        Key: `multipart-${algorithm.toLowerCase()}`,
        UploadId: created.UploadId,
        MultipartUpload: { Parts: [completedPart] },
      }),
    )
    if (checksumField(completedMp, algorithm) !== multipartDigests[algorithm]) {
      throw new Error(`${algorithm} CompleteMultipartUpload digest ${checksumField(completedMp, algorithm)} want ${multipartDigests[algorithm]}`)
    }
    const gotMp = await client.send(
      new GetObjectCommand({ Bucket: bucket, Key: `multipart-${algorithm.toLowerCase()}`, ChecksumMode: 'ENABLED' }),
    )
    if (!(await readBody(gotMp.Body)).equals(payload) || checksumField(gotMp, algorithm) !== multipartDigests[algorithm]) {
      throw new Error(`${algorithm} multipart GetObject digest ${checksumField(gotMp, algorithm)} want ${multipartDigests[algorithm]}`)
    }
  }
  return { tags, details: { algorithms: checksumVectors.map(([a]) => a) } }
}

async function scenarioSignedTrailer() {
  const bucket = bucketName('trailer')
  await ensureBucket(bucket)
  const payload = Buffer.from('js signed streaming trailer payload')
  const key = 'signed-trailer.txt'
  const digest = await signedStreamingTrailerPut(bucket, key, payload)
  const got = await client.send(new GetObjectCommand({ Bucket: bucket, Key: key, ChecksumMode: 'ENABLED' }))
  if (!(await readBody(got.Body)).equals(payload)) throw new Error('signed trailer payload mismatch')
  return { tags: ['trailer-signed'], details: { checksum: digest } }
}

function hmac(key, value) {
  return crypto.createHmac('sha256', key).update(value).digest()
}
function sha256Hex(value) {
  return crypto.createHash('sha256').update(value).digest('hex')
}
function signedStreamingTrailerPut(bucket, key, payload) {
  return new Promise((resolve, reject) => {
    const url = new URL(env.endpoint)
    const now = new Date()
    const amzDate = now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')
    const shortDate = amzDate.slice(0, 8)
    const scope = `${shortDate}/${env.region}/s3/aws4_request`
    const marker = 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER'
    const checksumHeader = 'x-amz-checksum-sha256'
    const trailerValue = crypto.createHash('sha256').update(payload).digest('base64')
    const host = url.host
    const reqPath = `/${bucket}/${key}`
    const canonicalHeaders =
      `content-encoding:aws-chunked\nhost:${host}\nx-amz-content-sha256:${marker}\nx-amz-date:${amzDate}\n` +
      `x-amz-decoded-content-length:${payload.length}\nx-amz-trailer:${checksumHeader}\n`
    const signedHeaders =
      'content-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer'
    const canonicalRequest = [
      'PUT',
      reqPath,
      '',
      canonicalHeaders,
      signedHeaders,
      marker,
    ].join('\n')
    const stringToSign = [
      'AWS4-HMAC-SHA256',
      amzDate,
      scope,
      sha256Hex(canonicalRequest),
    ].join('\n')
    const dateKey = hmac(Buffer.from('AWS4' + env.secretKey), shortDate)
    const regionKey = hmac(dateKey, env.region)
    const serviceKey = hmac(regionKey, 's3')
    const signingKey = hmac(serviceKey, 'aws4_request')
    const seed = crypto.createHmac('sha256', signingKey).update(stringToSign).digest('hex')
    let previous = seed
    const chunks = []
    const chunkSize = 8
    for (let offset = 0; offset < payload.length; offset += chunkSize) {
      const chunk = payload.subarray(offset, Math.min(offset + chunkSize, payload.length))
      const chunkString = [
        'AWS4-HMAC-SHA256-PAYLOAD',
        amzDate,
        scope,
        previous,
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        sha256Hex(chunk),
      ].join('\n')
      previous = crypto.createHmac('sha256', signingKey).update(chunkString).digest('hex')
      chunks.push(Buffer.from(`${chunk.length.toString(16)};chunk-signature=${previous}\r\n`))
      chunks.push(chunk, Buffer.from('\r\n'))
    }
    const zeroString = [
      'AWS4-HMAC-SHA256-PAYLOAD',
      amzDate,
      scope,
      previous,
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    ].join('\n')
    previous = crypto.createHmac('sha256', signingKey).update(zeroString).digest('hex')
    chunks.push(Buffer.from(`0;chunk-signature=${previous}\r\n`))
    const canonicalTrailer = `${checksumHeader}:${trailerValue}\n`
    const finalString = [
      'AWS4-HMAC-SHA256-TRAILER',
      amzDate,
      scope,
      previous,
      sha256Hex(canonicalTrailer),
    ].join('\n')
    const finalSig = crypto.createHmac('sha256', signingKey).update(finalString).digest('hex')
    chunks.push(Buffer.from(canonicalTrailer))
    chunks.push(Buffer.from('\r\n'))
    chunks.push(Buffer.from(`x-amz-trailer-signature:${finalSig}\r\n\r\n`))
    const body = Buffer.concat(chunks)
    const headers = {
      'Content-Encoding': 'aws-chunked',
      'X-Amz-Content-Sha256': marker,
      'X-Amz-Date': amzDate,
      'X-Amz-Decoded-Content-Length': String(payload.length),
      'X-Amz-Trailer': checksumHeader,
      Authorization: `AWS4-HMAC-SHA256 Credential=${env.accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${seed}`,
      'Content-Length': String(body.length),
    }
    const ca = process.env.E2E_CLIENT_CACERT ? fs.readFileSync(process.env.E2E_CLIENT_CACERT) : undefined
    const req = https.request(
      {
        hostname: url.hostname,
        port: url.port || 443,
        path: reqPath,
        method: 'PUT',
        headers,
        ca,
      },
      (res) => {
        const parts = []
        res.on('data', (d) => parts.push(d))
        res.on('end', () => {
          if (res.statusCode !== 200) {
            reject(new Error(`signed trailer status=${res.statusCode} body=${Buffer.concat(parts).toString()}`))
            return
          }
          resolve(trailerValue)
        })
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

async function scenarioNegativeNoMutation() {
  const bucket = bucketName('negative')
  await ensureBucket(bucket)
  await client
    .send(
      new PutObjectCommand({
        Bucket: bucket,
        Key: 'bad-checksum',
        Body: Buffer.from('bad checksum payload'),
        ChecksumAlgorithm: 'SHA256',
        ChecksumSHA256: Buffer.alloc(32).toString('base64'),
      }),
    )
    .then(() => {
      throw new Error('wrong checksum succeeded')
    })
    .catch((err) => {
      if (apiCode(err) !== 'BadDigest') throw err
    })
  await client
    .send(new HeadObjectCommand({ Bucket: bucket, Key: 'bad-checksum' }))
    .then(() => {
      throw new Error('bad checksum object was created')
    })
    .catch((err) => {
      if (!['NotFound', 'NoSuchKey'].includes(apiCode(err))) throw err
    })
  await client
    .send(
      new PutObjectCommand({
        Bucket: bucket,
        Key: 'kms-object',
        Body: Buffer.from('reject kms'),
        ServerSideEncryption: 'aws:kms',
      }),
    )
    .then(() => {
      throw new Error('KMS put succeeded')
    })
    .catch((err) => {
      if (apiCode(err) !== 'NotImplemented') throw err
    })
  await client
    .send(new HeadObjectCommand({ Bucket: bucket, Key: 'kms-object' }))
    .then(() => {
      throw new Error('rejected KMS object was created')
    })
    .catch((err) => {
      if (!['NotFound', 'NoSuchKey'].includes(apiCode(err))) throw err
    })
  const payload = Buffer.from('conditional delete preserve')
  const put = await client.send(
    new PutObjectCommand({ Bucket: bucket, Key: 'delete-cond', Body: payload, ChecksumAlgorithm: 'SHA256' }),
  )
  await client
    .send(new DeleteObjectCommand({ Bucket: bucket, Key: 'delete-cond', IfMatch: '"wrong-etag"' }))
    .then(() => {
      throw new Error('wrong If-Match delete succeeded')
    })
    .catch((err) => {
      if (apiCode(err) !== 'PreconditionFailed') throw err
    })
  const still = await client.send(new GetObjectCommand({ Bucket: bucket, Key: 'delete-cond' }))
  if (!(await readBody(still.Body)).equals(payload)) throw new Error('failed conditional delete mutated object')
  const realETag = put.ETag
  await client.send(new DeleteObjectCommand({ Bucket: bucket, Key: 'delete-cond', IfMatch: realETag }))
  if (env.topology === 'fs') {
    await client
      .send(
        new PutObjectLockConfigurationCommand({
          Bucket: bucket,
          ObjectLockConfiguration: {
            ObjectLockEnabled: 'Enabled',
            Rule: { DefaultRetention: { Mode: 'GOVERNANCE', DefaultEventHold: { Days: 5 } } },
          },
        }),
      )
      .then(() => {
        throw new Error('FS event-hold config succeeded')
      })
      .catch((err) => {
        if (apiCode(err) !== 'NotImplemented') throw err
      })
  }
  return { tags: ['negative-no-mutation'], details: { wrongChecksum: 'BadDigest', kms: 'NotImplemented' } }
}

async function scenarioDeleteObjectsChecksumETag() {
  const bucket = bucketName('deleteobjects')
  await ensureBucket(bucket)
  let wireCalls = 0
  const runDelete = async (input) => {
    deleteObjectsWireCaptures.length = 0
    let output = null
    let failure = null
    try {
      output = await client.send(new DeleteObjectsCommand(input))
    } catch (err) {
      failure = err
    }
    const wireHeaderValue = assertDeleteObjectsWireCaptures()
    wireCalls++
    return { output, failure, wireHeaderValue }
  }
  const put = async (key, payload) =>
    client.send(new PutObjectCommand({ Bucket: bucket, Key: key, Body: Buffer.from(payload) }))
  const headMissing = async (key) => {
    try {
      await client.send(new HeadObjectCommand({ Bucket: bucket, Key: key }))
    } catch (err) {
      return ['NotFound', 'NoSuchKey'].includes(apiCode(err))
    }
    return false
  }

  const matchedPut = await put('batch/matched', 'delete matched')
  const mismatchPut = await put('batch/mismatch', 'keep mismatch')
  let result = await runDelete({
    Bucket: bucket,
    Delete: {
      Objects: [
        { Key: 'batch/matched', ETag: matchedPut.ETag },
        { Key: 'batch/mismatch', ETag: '"wrong-etag"' },
      ],
    },
  })
  if (result.failure) throw result.failure
  if ((result.output.Deleted || []).length !== 1 || result.output.Deleted[0].Key !== 'batch/matched') {
    throw new Error(`conditional DeleteObjects Deleted=${JSON.stringify(result.output.Deleted)}`)
  }
  if ((result.output.Errors || []).length !== 1 || result.output.Errors[0].Key !== 'batch/mismatch' || result.output.Errors[0].Code !== 'PreconditionFailed') {
    throw new Error(`conditional DeleteObjects Errors=${JSON.stringify(result.output.Errors)}`)
  }
  if (!(await headMissing('batch/matched'))) throw new Error('matched conditional DeleteObjects object remains')
  const mismatchStill = await client.send(new GetObjectCommand({ Bucket: bucket, Key: 'batch/mismatch' }))
  if (!(await readBody(mismatchStill.Body)).equals(Buffer.from('keep mismatch'))) {
    throw new Error('mismatched conditional DeleteObjects mutated object')
  }
  const wireHeaderValue = result.wireHeaderValue
  deleteObjectsWireCaptures.length = 0

  const duplicatePut = await put('batch/duplicate', 'delete duplicate')
  result = await runDelete({
    Bucket: bucket,
    Delete: {
      Objects: [
        { Key: 'batch/duplicate', ETag: duplicatePut.ETag },
        { Key: 'batch/duplicate', ETag: duplicatePut.ETag },
      ],
    },
  })
  if (result.failure) throw result.failure
  if (
    (result.output.Deleted || []).length !== 2 ||
    result.output.Deleted.some((item) => item.Key !== 'batch/duplicate') ||
    (result.output.Errors || []).length !== 0
  ) {
    throw new Error(`duplicate DeleteObjects output=${JSON.stringify(result.output)}`)
  }
  if (!(await headMissing('batch/duplicate'))) throw new Error('duplicate DeleteObjects object remains')

  const conflictPut = await put('batch/conflict', 'keep conflict')
  result = await runDelete({
    Bucket: bucket,
    Delete: {
      Objects: [
        { Key: 'batch/conflict', ETag: conflictPut.ETag },
        { Key: 'batch/conflict', ETag: '"other-etag"' },
      ],
    },
  })
  if (apiCode(result.failure) !== 'InvalidRequest') {
    throw new Error(`conflicting duplicate DeleteObjects expected InvalidRequest, got ${apiCode(result.failure)}`)
  }
  const conflictStill = await client.send(new GetObjectCommand({ Bucket: bucket, Key: 'batch/conflict' }))
  if (!(await readBody(conflictStill.Body)).equals(Buffer.from('keep conflict'))) {
    throw new Error('conflicting duplicate DeleteObjects mutated object')
  }

  const etagVersionPut = await put('batch/etag-version', 'keep etag version')
  result = await runDelete({
    Bucket: bucket,
    Delete: {
      Objects: [{ Key: 'batch/etag-version', ETag: etagVersionPut.ETag, VersionId: 'null' }],
    },
  })
  if (apiCode(result.failure) !== 'InvalidRequest') {
    throw new Error(`ETag+VersionId DeleteObjects expected InvalidRequest, got ${apiCode(result.failure)}`)
  }
  const etagVersionStill = await client.send(new GetObjectCommand({ Bucket: bucket, Key: 'batch/etag-version' }))
  if (!(await readBody(etagVersionStill.Body)).equals(Buffer.from('keep etag version'))) {
    throw new Error('ETag+VersionId DeleteObjects mutated object')
  }

  const tags = ['deleteobjects-etag', 'deleteobjects-duplicate-conflict', 'negative-no-mutation']
  const details = {
    wireChecksumHeader: 'x-amz-checksum-crc32',
    wireChecksumValue: wireHeaderValue,
    duplicateDeleted: 2,
    conflictRejectedCode: 'InvalidRequest',
    etagVersionRejected: 'InvalidRequest',
  }
  if (env.topology === 'single-pool') {
    const versionedBucket = bucketName('deleteobjects-versioned')
    await ensureBucket(versionedBucket, true)
    const first = await client.send(
      new PutObjectCommand({ Bucket: versionedBucket, Key: 'versioned-key', Body: Buffer.from('version one') }),
    )
    const second = await client.send(
      new PutObjectCommand({ Bucket: versionedBucket, Key: 'versioned-key', Body: Buffer.from('version two') }),
    )
    if (!first.VersionId || !second.VersionId || first.VersionId === second.VersionId) {
      throw new Error(`version ids not distinct: ${first.VersionId}/${second.VersionId}`)
    }
    result = await runDelete({
      Bucket: versionedBucket,
      Delete: { Objects: [{ Key: 'versioned-key', ETag: second.ETag, VersionId: second.VersionId }] },
    })
    if (apiCode(result.failure) !== 'InvalidRequest') {
      throw new Error(`versioned ETag+VersionId expected InvalidRequest, got ${apiCode(result.failure)}`)
    }
    const before = await client.send(
      new ListObjectVersionsCommand({ Bucket: versionedBucket, Prefix: 'versioned-key' }),
    )
    if ((before.Versions || []).length !== 2) throw new Error(`versioned rejection changed history ${JSON.stringify(before.Versions)}`)
    result = await runDelete({
      Bucket: versionedBucket,
      Delete: { Objects: [{ Key: 'versioned-key', VersionId: first.VersionId }] },
    })
    if (result.failure) throw result.failure
    if (!(result.output.Deleted || []).some((item) => item.Key === 'versioned-key' && item.VersionId === first.VersionId)) {
      throw new Error(`versioned DeleteObjects Deleted=${JSON.stringify(result.output.Deleted)}`)
    }
    const current = await client.send(new GetObjectCommand({ Bucket: versionedBucket, Key: 'versioned-key' }))
    if (!(await readBody(current.Body)).equals(Buffer.from('version two'))) {
      throw new Error('versioned DeleteObjects changed current version')
    }
    const after = await client.send(
      new ListObjectVersionsCommand({ Bucket: versionedBucket, Prefix: 'versioned-key' }),
    )
    if ((after.Versions || []).length !== 1 || after.Versions[0].VersionId !== second.VersionId) {
      throw new Error(`versioned DeleteObjects remaining versions ${JSON.stringify(after.Versions)}`)
    }
    tags.push('deleteobjects-version')
    details.versionedDeletedVersionId = first.VersionId
    details.versionedRemainingVersionId = second.VersionId
  }
  details.wireCallsChecked = wireCalls
  return { tags, details }
}

async function scenarioEventHold() {
  const bucket = bucketName('eventhold')
  await ensureBucket(bucket, true, true)
  await client.send(
    new PutObjectLockConfigurationCommand({
      Bucket: bucket,
      ObjectLockConfiguration: {
        ObjectLockEnabled: 'Enabled',
        Rule: { DefaultRetention: { Mode: 'GOVERNANCE', DefaultEventHold: { Days: 7 } } },
      },
    }),
  )
  await client.send(new PutObjectCommand({ Bucket: bucket, Key: 'default-event', Body: Buffer.from('default event hold') }))
  const head = await client.send(new HeadObjectCommand({ Bucket: bucket, Key: 'default-event' }))
  if (head.ObjectLockEventHold !== 'ON' || head.ObjectLockEventHoldDurationDays !== 7) {
    throw new Error(`default event headers ${head.ObjectLockEventHold}/${head.ObjectLockEventHoldDurationDays}`)
  }
  const put = await client.send(
    new PutObjectCommand({
      Bucket: bucket,
      Key: 'explicit-event',
      Body: Buffer.from('explicit event hold'),
      ObjectLockMode: 'GOVERNANCE',
      ObjectLockEventHold: 'ON',
      ObjectLockEventHoldDurationDays: 5,
    }),
  )
  const ret = await client.send(
    new GetObjectRetentionCommand({ Bucket: bucket, Key: 'explicit-event', VersionId: put.VersionId }),
  )
  if (
    ret.Retention?.EventHold !== 'ON' ||
    ret.Retention?.EventHoldDuration?.Days !== 5 ||
    !ret.Retention?.RetainUntilDate
  ) {
    throw new Error(`explicit event retention ${JSON.stringify(ret.Retention)}`)
  }
  await client.send(
    new PutObjectRetentionCommand({
      Bucket: bucket,
      Key: 'explicit-event',
      VersionId: put.VersionId,
      Retention: { EventHold: 'OFF' },
    }),
  )
  const released = await client.send(
    new GetObjectRetentionCommand({ Bucket: bucket, Key: 'explicit-event', VersionId: put.VersionId }),
  )
  if (released.Retention?.EventHold !== 'OFF' || !released.Retention?.RetainUntilDate) {
    throw new Error(`released event retention ${JSON.stringify(released.Retention)}`)
  }
  return { tags: ['event-hold'], details: { defaultDays: 7, explicitDays: 5 } }
}

const scenarios = {
  'default-put-get': [['default-checksum', 'ordinary-upload-download'], scenarioDefaultPutGet],
  'default-multipart': [['default-checksum', 'multipart-upload-download'], scenarioDefaultMultipart],
  'response-validation': [['response-validation', 'default-checksum'], scenarioResponseValidation],
  listings: [['listing', 'listing-checksum'], scenarioListings],
  attributes: [['attributes'], scenarioAttributes],
  getpart: [['getpart'], scenarioGetPart],
  'algorithms-standard': [['algorithms-standard'], scenarioAlgorithmsStandard],
  'trailer-signed': [['trailer-signed'], scenarioSignedTrailer],
  'delete-objects-checksum-etag': [['deleteobjects-checksum'], scenarioDeleteObjectsChecksumETag],
  'negative-no-mutation': [['negative-no-mutation'], scenarioNegativeNoMutation],
  'event-hold': [['event-hold'], scenarioEventHold],
}

const order = [
  'default-put-get',
  'default-multipart',
  'response-validation',
  'listings',
  'attributes',
  'getpart',
  'algorithms-standard',
  'trailer-signed',
  'delete-objects-checksum-etag',
  'negative-no-mutation',
]
if (env.topology === 'single-pool') order.push('event-hold')

for (const name of order) {
  const [tags, fn] = scenarios[name]
  await runScenario(name, tags, fn)
}

result.finishedAt = new Date().toISOString()
fs.writeFileSync(env.results, JSON.stringify(result, null, 2) + '\n')
if (result.scenarios.some((s) => s.status !== 'passed')) process.exit(1)
