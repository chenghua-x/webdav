// main.ts - 最终完整版 Deno WebDAV 服务脚本 (增强日志输出)
// --- 依赖项 ---
// 使用特定版本以提高稳定性。如果需要最新版本，请查看 deno.land/x。
import { serve } from "https://deno.land/std@0.224.0/http/server.ts";
// 使用 esm.sh 替代
import { DOMParser, XMLSerializer } from "https://esm.sh/xml@1.0.0";

import { lookup } from "https://deno.land/x/mime_types@1.0.0/mod.ts"; // 修正 MIME 类型导入

// --- 配置 ---
// 服务监听端口，默认 8000。在 Deno Deploy 上会自动映射到 80/443 端口。
const PORT = parseInt(Deno.env.get("PORT") || "8000");

// 文件内容分块大小。1MB (1024 * 1024 字节)。
// 请注意：Base64 编码会使数据大小增加约 33%。
const CHUNK_SIZE = 1024 * 1024; // 1MB 分块

// --- 认证与 Upstash 凭据派生 ---

/**
 * 解析 HTTP Basic Authorization 头。
 * @param header Authorization 头字符串。
 * @returns 包含用户名和密码的对象，如果无效则返回 null。
 */
function parseAuthHeader(header: string | null): { username?: string; password?: string } | null {
    if (!header || !header.startsWith("Basic ")) {
        console.warn("[认证警告] Authorization 头缺失或格式不正确。");
        return null;
    }
    const encoded = header.substring(6).trim();
    // Deno 中 atob 用于 Base64 解码
    const decoded = atob(encoded);
    const [username, password] = decoded.split(":"); // 用户名是 Upstash DB ID，密码是 Token
    
    // 基本验证：Upstash Token 通常很长。
    if (!username || !password || username.length < 5 || password.length < 20) { 
        console.warn("[认证警告] 解码后的凭据格式无效或长度不足。");
        return null;
    }
    return { username, password };
}

/**
 * 认证请求并根据 WebDAV 用户名/密码派生 Upstash 凭据。
 * 用户名: Upstash DB ID (例如 profound-bat-15085)
 * 密码: Upstash Token (例如 ATrtAAIjcDEwZmFiMmVlZDNmODg0NzY1YWZhOTU0MDJlMjMxY2ZhZXAxMA)
 * @param req 传入的 Request 对象。
 * @returns 包含 `upstashUrl`、`upstashToken` 和 `upstashDbId` 的对象，如果认证失败则返回 null。
 */
function authenticateAndGetUpstashCredentials(req: Request): { upstashUrl: string; upstashToken: string; upstashDbId: string } | null {
    const authHeader = req.headers.get("Authorization");
    const credentials = parseAuthHeader(authHeader);

    if (!credentials) {
        console.warn("[认证失败] 未提供有效凭据。");
        return null;
    }

    const upstashDbId = credentials.username!; // 例如 profound-bat-15085
    const upstashToken = credentials.password!; // Upstash Token
    
    // 从 DB ID 构建 Upstash REST URL
    const upstashUrl = `https://${upstashDbId}.upstash.io`;

    console.log(`[认证成功] WebDAV 用户 "${upstashDbId}" 尝试连接。Upstash URL: ${upstashUrl}`);
    return { upstashUrl: upstashUrl, upstashToken: upstashToken, upstashDbId: upstashDbId };
}

// --- Redis 存储类 (为 Upstash REST API 适配) ---

// 存储项的信息接口
interface ItemInfo {
    exists: boolean;
    type?: 'file' | 'directory';
    size?: number;       // 原始大小 (字节)
    storedSize?: number; // 在 Redis 中实际存储的大小 (Base64 编码后的字节)
    created?: number;
    modified?: number;
    mimeType?: string;
    contentKey?: string; // 文件内容分块的基键
    chunkCount?: number; // 文件分块数量
}

class RedisStorage {
    private baseUrl: string;
    private token: string;
    private upstashDbId: string; // 用作用户数据在 Redis 中顶级 Key 前缀

    /**
     * 为特定的 Upstash Redis 实例初始化 RedisStorage。
     * @param baseUrl Upstash REST API URL (例如 https://profound-bat-15085.upstash.io)
     * @param token Upstash Token
     * @param upstashDbId 数据库 ID (例如 profound-bat-15085)，用于 Key 前缀。
     */
    constructor(baseUrl: string, token: string, upstashDbId: string) {
        this.baseUrl = baseUrl;
        this.token = token;
        this.upstashDbId = upstashDbId;
        console.log(`[存储初始化] 为用户 "${upstashDbId}" 初始化 Upstash 存储实例。`);
    }

    /**
     * 通过 Upstash REST API 执行单个 Redis 命令。
     * 参数会被转换为字符串。二进制数据必须由调用方法进行 Base64 编码。
     * @param command Redis 命令 (例如 'SET', 'HGETALL')。
     * @param args 命令参数。
     * @returns Upstash API 的结果。
     */
    private async executeCommand(command: string, ...args: (string | number | boolean)[]): Promise<any> {
        const processedArgs = args.map(arg => String(arg)); // 将所有参数转换为字符串以进行 JSON 序列化
        const requestBody = JSON.stringify([command, ...processedArgs]);

        try {
            const response = await fetch(this.baseUrl, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "Authorization": `Bearer ${this.token}`,
                },
                body: requestBody,
            });

            if (!response.ok) {
                const errorText = await response.text();
                // 仅在 HTTP 响应码不为 2xx 时才记录错误信息
                console.error(`[Upstash 错误] 命令 "${command}" 执行失败，HTTP 状态：${response.status}，错误信息：${errorText}`);
                throw new Error(`Upstash 命令失败: ${response.status} ${errorText}`);
            }
            const jsonResponse = await response.json();
            if (jsonResponse.error) {
                // Upstash API 自身报告的错误
                console.error(`[Upstash 错误] 命令 "${command}" 返回 API 错误：${jsonResponse.error}`);
                throw new Error(`Upstash API 错误: ${jsonResponse.error}`);
            }
            // console.debug(`[Upstash 调试] 命令 "${command}" 成功。`); // 调试时可开启
            return jsonResponse.result; // Upstash REST API 返回 { result: ..., error: ... }
        } catch (error) {
            // 网络错误或 JSON 解析错误等
            console.error(`[Upstash 错误] 命令 "${command}" 执行时发生异常:`, (error as Error).message);
            throw error;
        }
    }
    
    // --- Redis 命令包装器 (处理 Base64 和 Key 前缀) ---

    /** 设置 Redis 中的键值对。值可以是字符串或 Uint8Array (Base64 编码)。 */
    async set(key: string, value: string | Uint8Array, options?: { ex?: number }): Promise<string> {
        let valToStore: string;
        if (value instanceof Uint8Array) {
            valToStore = btoa(String.fromCharCode(...value)); // Base64 编码 Uint8Array
        } else {
            valToStore = value;
        }
        const cmd: (string | number)[] = ['SET', this.applyKeyPrefix(key), valToStore];
        if (options?.ex) cmd.push('EX', String(options.ex));
        console.debug(`[Redis命令] SET ${this.applyKeyPrefix(key)} (长度: ${valToStore.length})`);
        return await this.executeCommand(...cmd);
    }

    /** 从 Redis 获取值。如果原始值为 Uint8Array，则返回 Base64 字符串。 */
    async get(key: string): Promise<string | null> { // 返回 Base64 字符串用于二进制数据
        console.debug(`[Redis命令] GET ${this.applyKeyPrefix(key)}`);
        return await this.executeCommand('GET', this.applyKeyPrefix(key));
    }

    /** 在 Redis Hash 中设置字段-值对。 */
    async hset(key: string, field: string, value: string | number | boolean): Promise<number> {
        console.debug(`[Redis命令] HSET ${this.applyKeyPrefix(key)} ${field} ${value}`);
        return await this.executeCommand('HSET', this.applyKeyPrefix(key), field, String(value));
    }

    /** 在 Redis Hash 中设置多个字段-值对。 */
    async hmset(key: string, ...args: (string | number | boolean)[]): Promise<string> {
        console.debug(`[Redis命令] HMSET ${this.applyKeyPrefix(key)} ...`);
        return await this.executeCommand('HMSET', this.applyKeyPrefix(key), ...args.map(String));
    }

    /** 从 Redis Hash 中获取所有字段-值对。 */
    async hgetAll(key: string): Promise<Record<string, string> | null> {
        console.debug(`[Redis命令] HGETALL ${this.applyKeyPrefix(key)}`);
        const result = await this.executeCommand('HGETALL', this.applyKeyPrefix(key));
        if (result === null || result.length === 0) return null;

        const obj: Record<string, string> = {};
        for (let i = 0; i < result.length; i += 2) {
            obj[result[i]] = result[i + 1];
        }
        return obj;
    }

    /** 添加成员及其分数到 Redis Sorted Set。 */
    async zadd(key: string, score: number, member: string): Promise<number> {
        console.debug(`[Redis命令] ZADD ${this.applyKeyPrefix(key)} ${score} ${member}`);
        return await this.executeCommand('ZADD', this.applyKeyPrefix(key), score, member);
    }

    /** 从 Redis Sorted Set 中按范围获取成员。 */
    async zrange(key:string, start:number, stop:number, withScores?: boolean): Promise<string[]> {
        const cmd: (string | number | boolean)[] = ['ZRANGE', this.applyKeyPrefix(key), String(start), String(stop)];
        if (withScores) cmd.push('WITHSCORES');
        console.debug(`[Redis命令] ZRANGE ${this.applyKeyPrefix(key)} ${start} ${stop}`);
        return await this.executeCommand(...cmd);
    }
    
    /** 从 Redis Sorted Set 中移除成员。 */
    async zrem(key: string, member: string): Promise<number> {
        console.debug(`[Redis命令] ZREM ${this.applyKeyPrefix(key)} ${member}`);
        return await this.executeCommand('ZREM', this.applyKeyPrefix(key), member);
    }

    /** 从 Redis 中删除一个或多个键。 */
    async del(...keys: string[]): Promise<number> {
        const prefixedKeys = keys.map(k => this.applyKeyPrefix(k));
        console.debug(`[Redis命令] DEL ${prefixedKeys.join(', ')}`);
        return await this.executeCommand('DEL', ...prefixedKeys);
    }

    // --- Key 前缀处理 ---
    /** 将用户特定的数据库 ID 作为前缀应用于 Redis 键。 */
    private applyKeyPrefix(key: string): string {
        // 示例：如果 upstashDbId 是 "profound-bat-15085"，WebDAV 路径是 "/cherry-studio/backup.zip"，
        // 那么键会变成 "profound-bat-15085:webdav:file_meta:/cherry-studio/backup.zip"
        return `${this.upstashDbId}:${key}`;
    }

    // --- 路径规范化工具函数 ---

    /** 规范化 WebDAV 路径以便内部使用 (移除尾部斜杠，处理根路径)。 */
    private getKey(path: string): string {
        const normalizedPath = path === '/' ? '/' : path.endsWith('/') ? path.slice(0, -1) : path;
        // 使用 "webdav:" 前缀来区分我们的数据与 Upstash 中可能存在的其他数据
        return `webdav:${normalizedPath}`;
    }

    /** 获取给定路径的父 WebDAV 路径。 */
    private getParentPath(path: string): string | null {
        if (path === '/') return null;
        const normalizedPathPrefixRemoved = path.endsWith('/') ? path.slice(0, -1) : path;
        const lastSlashIndex = normalizedPathPrefixRemoved.lastIndexOf('/');
        if (lastSlashIndex <= 0) { // If it's "/file" or "file" -> parent is "/"
            return '/';
        }
        return normalizedPathPrefixRemoved.substring(0, lastSlashIndex);
    }

    /** 从 WebDAV 路径中提取项的名称。 */
    private getItemName(path: string): string {
        if (path === '/') return ''; // 根目录没有名称
        const parts = path.split('/').filter(p => p !== '');
        return parts[parts.length - 1];
    }

    /** 检查给定 WebDAV 路径是否存在项目。 */
    private async pathExists(path: string): Promise<boolean> {
        const itemInfo = await this.getItemInfo(path);
        return itemInfo.exists;
    }

    /** 获取 WebDAV 项的元数据。 */
    async getItemInfo(path: string): Promise<ItemInfo> {
        const normalizedWebDAVPathForMeta = this.getNormalizedWebDAVPathForMeta(path);

        const actualFileMetaKey = `webdav:file_meta:${normalizedWebDAVPathForMeta}`;
        const actualDirMetaKey = `webdav:dir_meta:${normalizedWebDAVPathForMeta}`;

        try {
            const [actualFileMeta, actualDirMeta] = await Promise.all([
                this.hgetAll(actualFileMetaKey),
                this.hgetAll(actualDirMetaKey)
            ]);

            if (actualFileMeta && Object.keys(actualFileMeta).length > 0) {
                console.log(`[getItemInfo] 找到文件元数据：${path}`);
                return {
                    exists: true,
                    type: 'file',
                    size: parseInt(actualFileMeta.size || '0'),
                    storedSize: parseInt(actualFileMeta.storedSize || '0'), // Base64 大小
                    created: parseInt(actualFileMeta.created || '0'),
                    modified: parseInt(actualFileMeta.modified || '0'),
                    mimeType: actualFileMeta.mimeType,
                    contentKey: actualFileMeta.contentKey,
                    chunkCount: parseInt(actualFileMeta.chunkCount || '0')
                };
            } else if (path === '/') { // 根目录在概念上总是存在
                console.log(`[getItemInfo] 路径是根目录 "/"。`);
                return {
                    exists: true,
                    type: 'directory',
                    created: 0, // 占位符
                    modified: 0, // 占位符
                };
            } else if (actualDirMeta && Object.keys(actualDirMeta).length > 0) {
                console.log(`[getItemInfo] 找到目录元数据：${path}`);
                return {
                    exists: true,
                    type: 'directory',
                    created: parseInt(actualDirMeta.created || '0'),
                    modified: parseInt(actualDirMeta.modified || '0'),
                };
            }
        } catch (error) {
            console.error(`[错误] 获取 ${path} 的项信息时发生错误:`, (error as Error).message);
            // 传播错误，让外层捕获并返回 500
            throw error;
        }
        console.log(`[getItemInfo] 未找到项：${path}`);
        return { exists: false };
    }

    // 辅助函数，获取在元数据键中使用的规范化 WebDAV 路径
    private getNormalizedWebDAVPathForMeta(path: string): string {
        // 返回路径，使其作为 Redis 键后缀的一部分
        // 例如：`/cherry-studio/backup.zip` 本身。
        return path === '/' ? '/' : path.endsWith('/') ? path.slice(0, -1) : path;
    }


    /** 列出目录内容。 */
    async listDirectoryContents(path: string): Promise<{ name: string; type: 'file' | 'directory'; modified: number }[]> {
        const normalizedPathForDirSet = `webdav:dir_contents:${this.getNormalizedWebDAVPathForMeta(path)}`;
        console.log(`[列表目录] 列出 ${path} 的内容。Redis 键: ${this.applyKeyPrefix(normalizedPathForDirSet)}`);
        const members = await this.zrange(normalizedPathForDirSet, 0, -1);

        const contents: { name: string; type: 'file' | 'directory'; modified: number }[] = [];
        for (const member of members) {
            const itemPath = `${this.getNormalizedWebDAVPathForMeta(path) === '/' ? '' : this.getNormalizedWebDAVPathForMeta(path)}/${member}`;
            const itemInfo = await this.getItemInfo(itemPath);
            if (itemInfo.exists) {
                contents.push({
                    name: member,
                    type: itemInfo.type!,
                    modified: itemInfo.modified || Date.now()
                });
            } else {
                // 清理目录 ZSET 中过期的条目
                console.warn(`[列表目录] 发现过期条目，正在清理：${itemPath}`);
                await this.zrem(normalizedPathForDirSet, member);
            }
        }
        console.log(`[列表目录] ${path} 共有 ${contents.length} 个项目。`);
        return contents;
    }

    /** 创建一个新目录。 */
    async createDirectory(path: string): Promise<boolean | "fileExists"> {
        console.log(`[创建目录] 请求创建目录：${path}`);
        const normalizedPathForMeta = this.getNormalizedWebDAVPathForMeta(path);
        const parentPath = this.getParentPath(path);
        const now = Date.now();

        const existingItem = await this.getItemInfo(path);
        if (existingItem.exists) {
            if (existingItem.type === 'file') {
                console.warn(`[创建目录] 路径 ${path} 已存在文件。`);
                return "fileExists";
            }
            console.log(`[创建目录] 目录 ${path} 已存在。`);
            return false; // 已存在目录
        }

        if (parentPath && !(await this.pathExists(parentPath) && (await this.getItemInfo(parentPath)).type === 'directory')) {
            // 父目录不存在或不是目录
            console.warn(`[创建目录失败] 父路径 ${parentPath} 不存在或不是目录。`);
            return false; 
        }

        const dirMetaKey = `webdav:dir_meta:${normalizedPathForMeta}`;
        await this.hmset(dirMetaKey,
            'type', 'directory',
            'created', String(now),
            'modified', String(now)
        );
        console.log(`[创建目录成功] 目录 ${path} 元数据已存入 Redis。`);

        if (parentPath) {
            const parentDirSetKey = `webdav:dir_contents:${this.getNormalizedWebDAVPathForMeta(parentPath)}`;
            await this.zadd(parentDirSetKey, 0, this.getItemName(path));
            console.log(`[创建目录] 已将 ${this.getItemName(path)} 添加到父目录 ${parentPath} 的内容列表。`);
        }
        return true;
    }

    /** 存储文件内容和元数据。处理 Base64 编码。 */
    async putFile(path: string, contentStream: ReadableStream<Uint8Array>, reqHeaders: Headers): Promise<{ status: 201 | 204, size: number, mimeType: string }> {
        console.log(`[保存文件] 请求保存文件：${path}`);
        const normalizedPathForMeta = this.getNormalizedWebDAVPathForMeta(path);
        const parentPath = this.getParentPath(path);
        const now = Date.now();

        const existingInfo = await this.getItemInfo(path); // 使用原始路径
        const isNew = !existingInfo.exists;

        if (parentPath && !(await this.pathExists(parentPath) && (await this.getItemInfo(parentPath)).type === 'directory')) {
            console.error(`[保存文件错误] 父目录 ${parentPath} 不存在或不是目录。`);
            throw new Error(`父目录 ${parentPath} 不存在或不是目录。`);
        }

        if (existingInfo.exists && existingInfo.type === 'file' && existingInfo.contentKey) {
            // 如果存在旧内容，进行覆盖时先删除
            console.log(`[保存文件] 文件 ${path} 已存在，正在删除旧内容以便覆盖。`);
            await this.deleteFileContent(existingInfo.contentKey, existingInfo.chunkCount || 0);
        } else if (existingInfo.type === 'directory') {
            console.error(`[保存文件错误] 无法将文件覆盖到现有目录 ${path}。`);
            throw new Error(`无法将文件覆盖到现有目录。`);
        }

        const fileId = crypto.randomUUID();// 此文件内容分块的唯一 ID
        console.log("[UUID 调试] 生成的 fileId:", fileId); // 应输出类似 "a1b2c3d4-..."
        let totalOriginalSize = 0;
        let totalStoredSize = 0; // Base64 编码后的实际存储大小
        let chunkIndex = 0;
        const reader = contentStream.getReader();

        console.log(`[保存文件] 开始分块读取文件内容 (文件 ID: ${fileId})。`);
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;

            const base64Chunk = btoa(String.fromCharCode(...value)); // Base64 编码分块
            const chunkKey = `webdav:content:${fileId}:${chunkIndex}`;
            await this.set(chunkKey, base64Chunk, { ex: 60 * 60 * 24 * 30 }); // 存储 Base64 字符串，设置 30 天过期（作为缓存，实际可能更长）
            
            totalOriginalSize += value.length;       // 接收到的原始字节
            totalStoredSize += base64Chunk.length;   // 实际存储到 Redis 的字节 (Base64)
            chunkIndex++;
            console.debug(`[保存文件] 已处理分块 ${chunkIndex}，原始大小: ${value.length}，编码后大小: ${base64Chunk.length}`);
        }
        console.log(`[保存文件] 文件内容读取完成。总分块数: ${chunkIndex}，总原始大小: ${totalOriginalSize}，总存储大小: ${totalStoredSize} (Base64)。`);

        const fileMetaKey = `webdav:file_meta:${normalizedPathForMeta}`; // 最终的元数据键结构
        const mimeType = reqHeaders.get("Content-Type") || lookup(path) || 'application/zip'; // 优先客户端 Content-Type，否则猜测，再否则使用通用 zip
        
        await this.hmset(fileMetaKey,
            'type', 'file',
            'size', String(totalOriginalSize),       // 记录原始大小
            'storedSize', String(totalStoredSize),   // 记录实际存储大小 (Base64)
            'created', String(existingInfo.created || now), // 如果是覆盖，保留创建时间
            'modified', String(now),
            'mimeType', mimeType,
            'contentKey', fileId,
            'chunkCount', String(chunkIndex)
        );
        console.log(`[保存文件成功] 文件 ${path} 的元数据已存入 Redis。`);

        if (parentPath) { // 如果是新文件或被覆盖的文件，需要重新添加到父目录的内容列表
            const parentDirSetKey = `webdav:dir_contents:${this.getNormalizedWebDAVPathForMeta(parentPath)}`;
            await this.zadd(parentDirSetKey, 0, this.getItemName(path));
            console.log(`[保存文件] 已将 ${this.getItemName(path)} 添加到父目录 ${parentPath} 的内容列表。`);
        }

        return { status: isNew ? 201 : 204, size: totalOriginalSize, mimeType: mimeType };
    }

    /** 将文件内容作为 ReadableStream 返回。处理 Base64 解码。 */
    async getFileContentStream(path: string): Promise<ReadableStream<Uint8Array>> {
        console.log(`[获取文件内容] 请求获取文件：${path}`);
        const normalizedPathForMeta = this.getNormalizedWebDAVPathForMeta(path);
        const fileInfo = await this.getItemInfo(path); // 使用原始路径

        if (!fileInfo.exists || fileInfo.type !== 'file' || !fileInfo.contentKey) {
            console.warn(`[获取文件内容警告] 文件 ${path} 不存在或不是有效文件。`);
            throw new Error("文件未找到或不是有效文件，无法获取内容。");
        }

        const fileId = fileInfo.contentKey;
        const chunkCount = fileInfo.chunkCount || 0;
        let currentChunkIndex = 0;

        console.log(`[获取文件内容] 开始为文件 ${path} 构建流 (文件 ID: ${fileId}，分块数: ${chunkCount})。`);
        return new ReadableStream({
            start: (controller) => {
                const readNextChunk = async () => {
                    if (currentChunkIndex < chunkCount) {
                        const chunkKey = `webdav:content:${fileId}:${currentChunkIndex}`;
                        const base64Chunk = await this.get(chunkKey); // 从 Redis 获取 Base64 字符串
                        if (base64Chunk) {
                            try {
                                // 将 Base64 字符串解码回 Uint8Array
                                const decodedChunk = Uint8Array.from(atob(base64Chunk as string), c => c.charCodeAt(0));
                                controller.enqueue(decodedChunk);
                                currentChunkIndex++;
                                // 递归读取下一个分块
                                readNextChunk();
                            } catch (e) {
                                console.error(`[获取文件内容错误] 分块 ${chunkKey} 的 Base64 解码失败:`, (e as Error).message);
                                controller.error(new Error(`Base64 解码失败，分块 ${chunkKey}：${(e as Error).message}`));
                            }
                        } else {
                            // 数据不一致：分块丢失
                            console.error(`[获取文件内容错误] 文件 ${path} 缺少分块：${chunkKey}`);
                            controller.error(new Error(`文件 ${path} 缺少分块：${chunkKey}`));
                        }
                    } else {
                        console.log(`[获取文件内容] 文件 ${path} 所有分块已读取完毕。`);
                        controller.close(); // 所有分块已读取
                    }
                };
                readNextChunk(); // 开始读取第一个分块
            },
            cancel(reason) {
                console.log(`[获取文件内容] 文件流因原因 "${reason}" 被取消。`);
            }
        });
    }

    /** 递归删除项目 (文件或目录)。 */
    async deleteItem(path: string): Promise<boolean> {
        console.log(`[删除项目] 请求删除项目：${path}`);
        const normalizedPathForMeta = this.getNormalizedWebDAVPathForMeta(path);
        const itemInfo = await this.getItemInfo(path);
        const parentPath = this.getParentPath(path);

        if (!itemInfo.exists) {
            console.warn(`[删除项目警告] 项目 ${path} 不存在。`);
            return false; // 项目不存在
        }

        if (itemInfo.type === 'file') {
            if (itemInfo.contentKey) {
                console.log(`[删除项目] 正在删除文件 ${path} 的内容。`);
                await this.deleteFileContent(itemInfo.contentKey, itemInfo.chunkCount || 0);
            }
            await this.del(`webdav:file_meta:${normalizedPathForMeta}`);
            console.log(`[删除项目成功] 已删除文件 ${path} 的元数据。`);
        } else if (itemInfo.type === 'directory') {
            console.log(`[删除项目] 正在递归删除目录 ${path} 的内容。`);
            // 递归删除目录内容
            const contents = await this.listDirectoryContents(path);
            for (const child of contents) {
                await this.deleteItem(`${this.getNormalizedWebDAVPathForMeta(path) === '/' ? '' : this.getNormalizedWebDAVPathForMeta(path)}/${child.name}`);
            }
            await this.del(`webdav:dir_meta:${normalizedPathForMeta}`);
            await this.del(`webdav:dir_contents:${normalizedPathForMeta}`);
            console.log(`[删除项目成功] 已删除目录 ${path} 的元数据和内容列表。`);
        }

        if (parentPath) {
            // 从父目录的内容列表中移除项目
            await this.zrem(`webdav:dir_contents:${this.getNormalizedWebDAVPathForMeta(parentPath)}`, this.getItemName(path));
            console.log(`[删除项目] 已从父目录 ${parentPath} 的内容列表中移除 ${this.getItemName(path)}。`);
        }

        return true;
    }

    /** 删除与文件相关的所有内容分块。 */
    private async deleteFileContent(fileId: string, chunkCount: number) {
        console.log(`[删除文件内容] 正在删除文件 ID 为 ${fileId} 的 ${chunkCount} 个内容分块。`);
        const keysToDelete: string[] = [];
        for (let i = 0; i < chunkCount; i++) {
            keysToDelete.push(`webdav:content:${fileId}:${i}`);
        }
        if (keysToDelete.length > 0) {
            await this.del(...keysToDelete); // 使用加前缀的 del
            console.log(`[删除文件内容成功] 已删除 ${keysToDelete.length} 个分块。`);
        } else {
            console.log(`[删除文件内容] 没有分块需要删除。`);
        }
    }

    /** 将项目从源路径移动到目标路径。 */
    async moveItem(sourcePath: string, destinationPath: string, overwrite: boolean): Promise<number> {
        console.log(`[移动项目] 从 ${sourcePath} 移动到 ${destinationPath}，覆盖: ${overwrite}`);
        const sourceInfo = await this.getItemInfo(sourcePath);
        if (!sourceInfo.exists) {
            console.warn(`[移动项目警告] 源路径 ${sourcePath} 不存在。`);
            return 404; // 未找到
        }

        const destinationInfo = await this.getItemInfo(destinationPath);

        if (destinationInfo.exists) {
            if (!overwrite) {
                console.warn(`[移动项目警告] 目标路径 ${destinationPath} 已存在且不允许覆盖。`);
                return 403; // 禁止 (客户端请求不覆盖)
            }
            // 如果目标是非空目录，WebDAV 可能会返回 409 或期望 Depth:Infinity
            // 为简化，我们递归删除目标以进行覆盖。
            if (destinationInfo.type === 'directory' && (await this.listDirectoryContents(destinationPath)).length > 0) {
                console.log(`[移动项目] 目标目录 ${destinationPath} 非空，正在删除以进行覆盖。`);
                await this.deleteItem(destinationPath); // 删除以进行覆盖
            } else {
                console.log(`[移动项目] 目标 ${destinationPath} 已存在，正在删除以进行覆盖。`);
                await this.deleteItem(destinationPath); // 删除以进行覆盖
            }
        }

        // 移动策略：复制然后删除。
        console.log(`[移动项目] 正在复制 ${sourcePath} 到 ${destinationPath}。`);
        await this.copyItemRecursive(sourcePath, destinationPath);
        console.log(`[移动项目] 复制完成，正在删除源 ${sourcePath}。`);
        await this.deleteItem(sourcePath); // 递归删除原始项目

        console.log(`[移动项目成功] ${sourcePath} 已成功移动到 ${destinationPath}。`);
        return destinationInfo.exists ? 204 : 201; // 204 如果覆盖，201 如果新建
    }

    /** 将项目从源路径复制到目标路径。 */
    async copyItem(sourcePath: string, destinationPath: string, overwrite: boolean): Promise<number> {
        console.log(`[复制项目] 从 ${sourcePath} 复制到 ${destinationPath}，覆盖: ${overwrite}`);
        const sourceInfo = await this.getItemInfo(sourcePath);
        if (!sourceInfo.exists) {
            console.warn(`[复制项目警告] 源路径 ${sourcePath} 不存在。`);
            return 404; // 未找到
        }

        const destinationInfo = await this.getItemInfo(destinationPath);

        if (destinationInfo.exists) {
            if (!overwrite) {
                console.warn(`[复制项目警告] 目标路径 ${destinationPath} 已存在且不允许覆盖。`);
                return 403; // 禁止
            }
            console.log(`[复制项目] 目标 ${destinationPath} 已存在，正在删除以进行覆盖。`);
            await this.deleteItem(destinationPath); // 覆盖意味着删除
        }

        console.log(`[复制项目] 正在复制 ${sourcePath} 到 ${destinationPath}。`);
        await this.copyItemRecursive(sourcePath, destinationPath);

        console.log(`[复制项目成功] ${sourcePath} 已成功复制到 ${destinationPath}。`);
        return destinationInfo.exists ? 204 : 201;
    }

    /** 递归复制项目的辅助函数。 */
    private async copyItemRecursive(sourcePath: string, destinationPath: string): Promise<void> {
        const sourceInfo = await this.getItemInfo(sourcePath);
        if (!sourceInfo.exists) {
            console.warn(`[复制递归] 源路径 ${sourcePath} 不存在，无法递归复制。`);
            return;
        }

        if (sourceInfo.type === 'file') {
            console.log(`[复制递归] 正在复制文件 ${sourcePath} 到 ${destinationPath}。`);
            await this.copyFile(sourcePath, destinationPath, sourceInfo);
        } else if (sourceInfo.type === 'directory') {
            console.log(`[复制递归] 正在复制目录 ${sourcePath} 到 ${destinationPath}。`);
            // 首先创建目标目录
            await this.createDirectory(destinationPath);
            // 递归复制其内容
            const children = await this.listDirectoryContents(sourcePath);
            for (const child of children) {
                const childSourcePath = `${this.getNormalizedWebDAVPathForMeta(sourcePath) === '/' ? '' : this.getNormalizedWebDAVPathForMeta(sourcePath)}/${child.name}`;
                const childDestinationPath = `${this.getNormalizedWebDAVPathForMeta(destinationPath) === '/' ? '' : this.getNormalizedWebDAVPathForMeta(destinationPath)}/${child.name}`;
                await this.copyItemRecursive(childSourcePath, childDestinationPath);
            }
        }
    }

    /** 复制单个文件内容和元数据。 */
    private async copyFile(sourcePath: string, destinationPath: string, sourceFileInfo: ItemInfo): Promise<void> {
        const now = Date.now();
        const fileId = crypto.randomUUID(); // 复制文件内容的新 UUID
        console.log("[UUID 调试] 生成的 fileId:", fileId); // 应输出类似 "a1b2c3d4-..."
        const sourceFileId = sourceFileInfo.contentKey!;
        const chunkCount = sourceFileInfo.chunkCount || 0;
        let totalOriginalSize = 0;
        let totalStoredSize = 0; // Base64 编码后的存储大小

        console.log(`[复制文件] 正在复制文件内容 (源文件 ID: ${sourceFileId}，目标文件 ID: ${fileId})。`);
        // 逐个复制内容分块
        for (let i = 0; i < chunkCount; i++) {
            const sourceChunkKey = `webdav:content:${sourceFileId}:${i}`;
            const destinationChunkKey = `webdav:content:${fileId}:${i}`;
            const base64Chunk = await this.get(sourceChunkKey) as string; // 获取 Base64 字符串
            if (base64Chunk) {
                await this.set(destinationChunkKey, base64Chunk); // 设置 Base64 字符串
                totalStoredSize += base64Chunk.length; // 积累新文件的存储大小
            } else {
                console.warn(`[复制文件警告] 复制过程中源分块 ${sourceChunkKey} 丢失。`);
            }
        }
        totalOriginalSize = sourceFileInfo.size || 0; // 使用源文件记录的原始大小

        // 复制文件元数据
        const fileMetaKey = `webdav:file_meta:${this.getNormalizedWebDAVPathForMeta(destinationPath)}`;
        await this.hmset(fileMetaKey,
            'type', 'file',
            'size', String(totalOriginalSize),
            'storedSize', String(totalStoredSize),
            'created', String(now), // 新复制的创建时间
            'modified', String(now), // 新复制的修改时间
            'mimeType', sourceFileInfo.mimeType || 'application/zip', // 默认 zip 或源文件的 MIME
            'contentKey', fileId,
            'chunkCount', String(chunkCount)
        );
        console.log(`[复制文件成功] 已复制文件 ${sourcePath} 的元数据到 ${destinationPath}。`);

        // 添加到目标父目录的内容列表
        const parentPath = this.getParentPath(destinationPath);
        if (parentPath) {
            const parentDirSetKey = `webdav:dir_contents:${this.getNormalizedWebDAVPathForMeta(parentPath)}`;
            await this.zadd(parentDirSetKey, 0, this.getItemName(destinationPath));
            console.log(`[复制文件] 已将 ${this.getItemName(destinationPath)} 添加到父目录 ${parentPath} 的内容列表。`);
        }
    }
}


// --- WebDAV 处理函数 ---

async function handlePropfind(req: Request, path: string, storage: RedisStorage): Promise<Response> {
    console.log(`[WebDAV 请求] 处理 PROPFIND：${path}`);
    const depth = req.headers.get("Depth") || "1";
    
    const itemInfo = await storage.getItemInfo(path);

    if (!itemInfo.exists && path !== '/') { // 根目录是特殊情况，概念上总是存在
        console.warn(`[PROPFIND] 未找到项目：${path}`);
        return new Response("Not Found", { status: 404 });
    }

    let responseXml = `<D:multistatus xmlns:D="DAV:">`;

    // 总是包含所请求资源自身的属性
    responseXml += `<D:response>`;
    responseXml += `  <D:href>${path}</D:href>`;
    responseXml += `  <D:propstat>`;
    responseXml += `    <D:prop>`;
    if (itemInfo.type === 'directory' || path === '/') {
        responseXml += `      <D:resourcetype><D:collection/></D:resourcetype>`;
    } else {
        responseXml += `      <D:resourcetype/>`;
        responseXml += `      <D:getcontentlength>${itemInfo.size || 0}</D:getcontentlength>`;
        responseXml += `      <D:getcontenttype>${itemInfo.mimeType || 'application/octet-stream'}</D:getcontenttype>`;
    }
    responseXml += `      <D:getlastmodified>${new Date(itemInfo.modified || Date.now()).toUTCString()}</D:getlastmodified>`;
    responseXml += `    </D:prop>`;
    responseXml += `    <D:status>HTTP/1.1 200 OK</D:status>`;
    responseXml += `  </D:propstat>`;
    responseXml += `</D:response>`;

    // 如果深度为 1 或 infinity 且是目录，则列出并包含子项
    if ((depth === "1" || depth === "infinity") && (itemInfo.type === 'directory' || path === '/')) {
        const children = await storage.listDirectoryContents(path);
        for (const child of children) {
            const childPath = `${path === '/' ? '' : path}/${child.name}`;
            const childItemInfo = await storage.getItemInfo(childPath); // 获取信息以确保属性准确
            responseXml += `<D:response>`;
            responseXml += `  <D:href>${childPath}</D:href>`;
            responseXml += `  <D:propstat>`;
            responseXml += `    <D:prop>`;
            if (childItemInfo.type === 'directory') {
                responseXml += `      <D:resourcetype><D:collection/></D:resourcetype>`;
            } else {
                responseXml += `      <D:resourcetype/>`;
                responseXml += `      <D:getcontentlength>${childItemInfo.size || 0}</D:getcontentlength>`;
                responseXml += `      <D:getcontenttype>${childItemInfo.mimeType || 'application/octet-stream'}</D:getcontenttype>`;
            }
            responseXml += `      <D:getlastmodified>${new Date(childItemInfo.modified || Date.now()).toUTCString()}</D:getlastmodified>`;
            responseXml += `    </D:prop>`;
            // WebDAV 客户端通常期望每个响应都是 200 OK，即使是多状态响应中的子项。
            responseXml += `    <D:status>HTTP/1.1 200 OK</D:status>`;
            responseXml += `  </D:propstat>`;
            responseXml += `</D:response>`;
        }
    }

    responseXml += `</D:multistatus>`;
    console.log(`[PROPFIND] 响应状态: 207 Multi-Status。`);
    return new Response(responseXml, {
        status: 207, // Multi-Status
        headers: {
            "Content-Type": "application/xml; charset=utf-8",
        },
    });
}

async function handleGet(req: Request, path: string, storage: RedisStorage): Promise<Response> {
    console.log(`[WebDAV 请求] 处理 GET：${path}`);
    const fileInfo = await storage.getItemInfo(path);
    if (!fileInfo.exists || fileInfo.type !== 'file') {
        console.warn(`[GET] 文件 ${path} 未找到或不是文件。`);
        return new Response("Not Found", { status: 404 });
    }

    try {
        const fileStream = await storage.getFileContentStream(path);
        // 客户端期望原始大小和 MIME 类型
        console.log(`[GET] 成功获取文件 ${path} 的流。大小: ${fileInfo.size}，类型: ${fileInfo.mimeType}`);
        return new Response(fileStream, {
            status: 200,
            headers: {
                "Content-Type": fileInfo.mimeType || "application/octet-stream",
                "Content-Length": String(fileInfo.size), // 使用原始大小
                "Last-Modified": new Date(fileInfo.modified!).toUTCString(),
            },
        });
    } catch (error) {
        console.error(`[错误] 获取文件 ${path} 内容时发生错误: ${error.message}`);
        // 针对缺块的特定错误可能表示数据损坏或上传问题
        if (error instanceof Error && error.message.includes("Missing chunk")) {
            return new Response("内部服务器错误: 文件数据损坏或不完整。", { status: 500 });
        }
        return new Response(`内部服务器错误: ${(error as Error).message}`, { status: 500 });
    }
}

async function handlePut(req: Request, path: string, storage: RedisStorage, reqHeaders: Headers): Promise<Response> {
    console.log(`[WebDAV 请求] 处理 PUT：${path}`);
    if (!req.body) {
        console.warn(`[PUT] 请求正文缺失。`);
        return new Response("Bad Request: Missing body", { status: 400 });
    }

    try {
        // 将请求头传递给 putFile 以提取 Content-Length/Type
        const { status, size, mimeType } = await storage.putFile(path, req.body, reqHeaders);
        console.log(`[PUT] 文件 ${path} 成功上传。状态：${status}，原始大小: ${size}，MIME 类型: ${mimeType}`);
        return new Response(null, {
            status: status,
            headers: {
                "Content-Length": "0", // 响应没有正文
                "Content-Location": path,
            },
        });
    } catch (error) {
        console.error(`[错误] PUT 操作 ${path} 时发生错误: ${error.message}`);
        if (error instanceof Error && error.message.includes("Cannot PUT file over an existing directory")) {
            return new Response("冲突: 无法将文件覆盖到现有目录。", { status: 409 });
        }
        if (error instanceof Error && error.message.includes("Parent directory")) {
            return new Response("冲突: 父目录不存在或不是目录。", { status: 409 });
        }
        return new Response(`内部服务器错误: ${(error as Error).message}`, { status: 500 });
    }
}

async function handleDelete(path: string, storage: RedisStorage): Promise<Response> {
    console.log(`[WebDAV 请求] 处理 DELETE：${path}`);
    const itemInfo = await storage.getItemInfo(path);
    if (!itemInfo.exists) {
        console.warn(`[DELETE] 项目 ${path} 不存在。`);
        return new Response("Not Found", { status: 404 });
    }

    if (itemInfo.type === 'directory') {
        const contents = await storage.listDirectoryContents(path);
        if (contents.length > 0 && req.headers.get("Depth") !== "infinity") {
            // WebDAV 规范：非空目录删除需要 Depth: infinity 头
            console.warn(`[DELETE] 目录 ${path} 非空，需要 Depth: infinity 头。`);
            return new Response("冲突: 目录非空。请使用 Depth: infinity 头进行递归删除。", { status: 409 });
        }
    }

    const success = await storage.deleteItem(path);
    if (!success) {
        console.error(`[错误] 删除项目 ${path} 时失败。`);
        return new Response("内部服务器错误。", { status: 500 });
    }
    console.log(`[DELETE] 项目 ${path} 成功删除。状态: 204 No Content。`);
    return new Response(null, { status: 204 }); // 无内容
}

async function handleMkcol(path: string, storage: RedisStorage): Promise<Response> {
    console.log(`[WebDAV 请求] 处理 MKCOL：${path}`);
    try {
        const success = await storage.createDirectory(path);
        if (success === true) {
            console.log(`[MKCOL] 目录 ${path} 成功创建。状态: 201 Created。`);
            return new Response(null, { status: 201 }); // 已创建
        } else if (success === false) {
            // 这通常意味着父目录未找到或已存在目录。
            console.warn(`[MKCOL] 目录 ${path} 未创建。父目录缺失或已存在。`);
            return new Response("冲突或前置条件失败: 父目录缺失或已存在目录。", { status: 409 });
        } else if (success === "fileExists") {
            console.warn(`[MKCOL] 路径 ${path} 已存在文件。`);
            return new Response("方法不允许: 此路径已存在文件。", { status: 405 });
        }
        console.error(`[错误] MKCOL 操作 ${path} 返回未知结果。`);
        return new Response("内部服务器错误", { status: 500 }); // 普遍捕获
    } catch (error) {
        console.error(`[错误] MKCOL 操作 ${path} 时发生异常: ${error.message}`);
        return new Response(`内部服务器错误: ${(error as Error).message}`, { status: 500 });
    }
}

async function handleMove(req: Request, path: string, storage: RedisStorage): Promise<Response> {
    console.log(`[WebDAV 请求] 处理 MOVE：从 ${path}`);
    const destinationHeader = req.headers.get("Destination");
    if (!destinationHeader) {
        console.warn(`[MOVE] Destination 头缺失。`);
        return new Response("Bad Request: Missing Destination header", { status: 400 });
    }
    const destinationPath = new URL(destinationHeader).pathname;
    const overwrite = req.headers.get('Overwrite') === 'F' ? false : true;
    console.log(`[MOVE] 到 ${destinationPath}，覆盖: ${overwrite}`);

    try {
        const status = await storage.moveItem(path, destinationPath, overwrite);

        if (status === 201) {
            console.log(`[MOVE] 成功移动，目标新建。状态: 201 Created。`);
            return new Response(null, { status: 201 }); // 已创建
        }
        if (status === 204) {
            console.log(`[MOVE] 成功移动，目标已覆盖或无内容。状态: 204 No Content。`);
            return new Response(null, {status: 204}); // HTTP 204 (无内容) 如果成功且响应无内容
        }
        if (status === 403) {
            console.warn(`[MOVE] 移动受禁止：不允许覆盖且目标存在。`);
            return new Response("禁止: 不允许覆盖且目标存在。", { status: 403 });
        }
        if (status === 404) {
            console.warn(`[MOVE] 移动失败：源或目标父路径未找到。`);
            return new Response("未找到: 源或目标父路径未找到。", { status: 404 });
        }
        if (status === 409) {
            console.warn(`[MOVE] 移动冲突：目标存在且未明确请求覆盖。`);
            return new Response("冲突: 目标存在且未明确请求覆盖。", { status: 409 });
        }
        console.error(`[错误] MOVE 操作 ${path} 到 ${destinationPath} 返回未知状态: ${status}。`);
        return new Response("内部服务器错误。", { status: 500 });
    } catch (error) {
        console.error(`[错误] MOVE 操作从 ${path} 到 ${destinationPath} 时发生异常: ${error.message}`);
        return new Response(`内部服务器错误: ${(error as Error).message}`, { status: 500 });
    }
}

async function handleCopy(req: Request, path: string, storage: RedisStorage): Promise<Response> {
    console.log(`[WebDAV 请求] 处理 COPY：从 ${path}`);
    const destinationHeader = req.headers.get("Destination");
    if (!destinationHeader) {
        console.warn(`[COPY] Destination 头缺失。`);
        return new Response("Bad Request: Missing Destination header", { status: 400 });
    }
    const destinationPath = new URL(destinationHeader).pathname;
    const overwrite = req.headers.get('Overwrite') === 'F' ? false : true;
    console.log(`[COPY] 到 ${destinationPath}，覆盖: ${overwrite}`);

    try {
        const status = await storage.copyItem(path, destinationPath, overwrite);

        if (status === 201) {
            console.log(`[COPY] 成功复制，目标新建。状态: 201 Created。`);
            return new Response(null, { status: 201 }); // 已创建
        }
        if (status === 204) {
            console.log(`[COPY] 成功复制，目标已覆盖。状态: 204 No Content。`);
            return new Response(null, { status: 204 }); // 无内容
        }
        if (status === 403) {
            console.warn(`[COPY] 复制受禁止：不允许覆盖且目标存在。`);
            return new Response("禁止: 不允许覆盖且目标存在。", { status: 403 });
        }
        if (status === 404) {
            console.warn(`[COPY] 复制失败：源或目标父路径未找到。`);
            return new Response("未找到: 源或目标父路径未找到。", { status: 404 });
        }
        if (status === 409) {
            console.warn(`[COPY] 复制冲突：目标存在。`);
            return new Response("冲突: 目标存在。", { status: 409 });
        }
        console.error(`[错误] COPY 操作从 ${path} 到 ${destinationPath} 返回未知状态: ${status}。`);
        return new Response("内部服务器错误。", { status: 500 });
    } catch (error) {
        console.error(`[错误] COPY 操作从 ${path} 到 ${destinationPath} 时发生异常: ${error.message}`);
        return new Response(`内部服务器错误: ${(error as Error).message}`, { status: 500 });
    }
}

async function handleHead(path: string, storage: RedisStorage): Promise<Response> {
    console.log(`[WebDAV 请求] 处理 HEAD：${path}`);
    const fileInfo = await storage.getItemInfo(path);
    if (!fileInfo.exists || fileInfo.type !== 'file') {
        console.warn(`[HEAD] 文件 ${path} 未找到或不是文件。`);
        return new Response("Not Found", { status: 404 });
    }

    console.log(`[HEAD] 成功获取文件 ${path} 的信息。大小: ${fileInfo.size}，类型: ${fileInfo.mimeType}`);
    return new Response(null, {
        status: 200,
        headers: {
            "Content-Type": fileInfo.mimeType || "application/octet-stream",
            "Content-Length": String(fileInfo.size), // 原始大小
            "Last-Modified": new Date(fileInfo.modified!).toUTCString(),
        },
    });
}

// --- 主要请求处理器 ---
async function handleWebDAVRequest(
    req: Request,
    path: string,
    storage: RedisStorage // Storage 实例现在按请求传递
): Promise<Response> {
    const method = req.method;

    // 更详细的请求日志
    console.log(`${new Date().toISOString()} - [请求] ${method} ${path} (User Agent: ${req.headers.get("User-Agent") || "未知"})`);

    try {
        switch (method) {
            case "PROPFIND":
                return await handlePropfind(req, path, storage);
            case "GET":
                return await handleGet(req, path, storage);
            case "PUT":
                return await handlePut(req, path, storage, req.headers);
            case "DELETE":
                return await handleDelete(path, storage);
            case "MKCOL":
                return await handleMkcol(path, storage);
            case "MOVE":
                return await handleMove(req, path, storage);
            case "COPY":
                return await handleCopy(req, path, storage);
            case "HEAD":
                return await handleHead(path, storage);
            case "OPTIONS":
                console.log(`[WebDAV 请求] 处理 OPTIONS：${path}`);
                return new Response(null, {
                    status: 200,
                    headers: {
                        "Allow": "OPTIONS, GET, HEAD, PUT, DELETE, COPY, MOVE, MKCOL, PROPFIND",
                        "DAV": "1, 2", // 指示支持 WebDAV 级别 2 (对于锁定，我们没有完全实现，但头文件表明兼容性)
                        "MS-Author-Via": "DAV", // 用于 Windows 兼容性
                    },
                });
            default:
                console.warn(`[WebDAV 请求警告] 不支持的方法: ${method}`);
                return new Response("Method Not Allowed", { status: 405 });
        }
    } catch (error) {
        // 捕获所有未被特定处理函数捕获的意外错误
        console.error(`[错误] 处理 ${method} 请求 ${path} 时发生意外错误:`, (error as Error).message, error);
        return new Response(`内部服务器错误: 由于未知原因，请求处理失败。`, { status: 500 });
    }
}


// --- 主服务器初始化 ---

console.log(`[服务启动] WebDAV 服务正在监听 http://localhost:${PORT}`);
// Deno Deploy 会在内部将 80/443 端口映射到这个内部监听端口。

// ... (之前的代码)

serve(async (req) => {
    // 1. 认证并获取当前请求的 Upstash 凭据
    const authenticationDetails = authenticateAndGetUpstashCredentials(req);

    if (!authenticationDetails) {
        console.warn(`[认证失败] 请求未经授权。`);
        return new Response("Unauthorized", {
            status: 401,
            headers: {
                "WWW-Authenticate": 'Basic realm="WebDAV Service"',
            },
        });
    }

    // 2. 为当前认证用户创建一个专用的 RedisStorage 实例
    // 这确保每个认证用户与“自己的” Upstash DB 作用域的键进行交互。
    const userSpecificStorage = new RedisStorage(
        authenticationDetails.upstashUrl,
        authenticationDetails.upstashToken,
        authenticationDetails.upstashDbId // <-- 注意：这里是修正后的代码，补充了第三个参数
    );

    // 3. 解析请求 URL 路径
    const url = new URL(req.url);
    const path = decodeURIComponent(url.pathname); // 来自客户端的路径，例如 /cherry-studio/backup.zip

    // 4. 使用用户专用的存储处理 WebDAV 请求
    return await handleWebDAVRequest(req, path, userSpecificStorage);

}, { port: PORT });
