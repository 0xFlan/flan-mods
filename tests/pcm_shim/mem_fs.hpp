// Shared in-memory host filesystem for the pcm shim tests. Host keys are
// stored relative to the host root: a leading '/' selects the root, and a
// relative path is resolved against State::cwd.
#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "pcm_shim.hpp"

namespace memfs {

struct Node {
  bool dir = false;
  std::string data;
  uint64_t creation_ms = 1000;
  uint64_t access_ms = 2000;
  uint64_t write_ms = 3000;
  uint64_t id = 0;
};

struct State {
  std::map<std::string, Node> nodes;
  uint64_t next_id = 1;
  std::string cwd = "mods/kero";
};

struct File {
  State* st;
  std::string path;
  uint32_t flags;
};

struct Search {
  std::vector<std::string> entries;  // full host keys
  size_t index = 0;
};

inline void set_error(uint32_t* error, uint32_t code) {
  if (error != nullptr) *error = code;
}

inline std::string path_base(const std::string& path) {
  const size_t slash = path.find_last_of('/');
  return slash == std::string::npos ? path : path.substr(slash + 1);
}

inline std::string path_parent(const std::string& path) {
  const size_t slash = path.find_last_of('/');
  return slash == std::string::npos ? std::string() : path.substr(0, slash);
}

inline bool wc_match(const std::string& pat, const std::string& text) {
  auto low = [](char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
  };
  size_t p = 0, t = 0;
  size_t star = std::string::npos, mark = 0;
  while (t < text.size()) {
    const char pc = p < pat.size() ? low(pat[p]) : '\0';
    const char tc = low(text[t]);
    if (p < pat.size() && (pc == '?' || pc == tc)) {
      ++p;
      ++t;
    } else if (p < pat.size() && pc == '*') {
      star = p++;
      mark = t;
    } else if (star != std::string::npos) {
      p = star + 1;
      t = ++mark;
    } else {
      return false;
    }
  }
  while (p < pat.size() && pat[p] == '*') ++p;
  return p == pat.size();
}

inline std::string host_key(State* st, const char* path) {
  std::string p = path != nullptr ? path : "";
  if (!p.empty() && p[0] == '/') return p.substr(1);
  if (p.empty()) return st->cwd;
  return st->cwd.empty() ? p : st->cwd + "/" + p;
}

inline bool dir_exists(State* st, const std::string& path) {
  if (path.empty() || path == st->cwd) return true;
  auto it = st->nodes.find(path);
  return it != st->nodes.end() && it->second.dir;
}

inline void fill_file_info(const std::string& name, const Node& n,
                           pcm::PcmShimFileInfo* out) {
  std::memset(out, 0, sizeof(*out));
  std::strncpy(out->name, name.c_str(), sizeof(out->name) - 1);
  out->size = n.dir ? 0 : n.data.size();
  out->creation_ms = n.creation_ms;
  out->access_ms = n.access_ms;
  out->write_ms = n.write_ms;
  out->file_id = n.id;
  out->attributes = n.dir ? 0x10u : 0x80u;
}

inline void* fs_open(void* ctx, const char* path, uint32_t flags,
                     uint32_t* error) {
  State* st = static_cast<State*>(ctx);
  if (path == nullptr) {
    set_error(error, 87);
    return nullptr;
  }
  const std::string key = host_key(st, path);
  auto it = st->nodes.find(key);
  if (it != st->nodes.end()) {
    if ((flags & pcm::kPcmShimOpenExclusive) != 0) {
      set_error(error, 80);
      return nullptr;
    }
    Node& n = it->second;
    if (n.dir) {
      if ((flags & pcm::kPcmShimOpenDirectory) == 0 ||
          (flags & (pcm::kPcmShimOpenWrite | pcm::kPcmShimOpenTruncate)) !=
              0) {
        set_error(error, 5);
        return nullptr;
      }
    } else if ((flags & pcm::kPcmShimOpenTruncate) != 0) {
      if ((flags & pcm::kPcmShimOpenWrite) == 0) {
        set_error(error, 5);
        return nullptr;
      }
      n.data.clear();
    }
  } else {
    if ((flags & pcm::kPcmShimOpenCreate) == 0) {
      set_error(error, 2);
      return nullptr;
    }
    if (!dir_exists(st, path_parent(key))) {
      set_error(error, 3);
      return nullptr;
    }
    Node n;
    n.id = st->next_id++;
    st->nodes.emplace(key, std::move(n));
  }
  File* f = new File();
  f->st = st;
  f->path = key;
  f->flags = flags;
  return f;
}

inline Node* find_node(File* f, uint32_t* error) {
  auto it = f->st->nodes.find(f->path);
  if (it == f->st->nodes.end()) {
    set_error(error, 2);
    return nullptr;
  }
  return &it->second;
}

inline int64_t fs_read(void* ctx, void* file, uint64_t offset, void* out,
                       size_t cap, uint32_t* error) {
  (void)ctx;
  File* f = static_cast<File*>(file);
  if ((f->flags & pcm::kPcmShimOpenRead) == 0) {
    set_error(error, 5);
    return -1;
  }
  Node* n = find_node(f, error);
  if (n == nullptr) return -1;
  if (n->dir) {
    set_error(error, 5);
    return -1;
  }
  if (offset >= n->data.size()) return 0;
  const size_t avail = n->data.size() - static_cast<size_t>(offset);
  const size_t count = std::min(cap, avail);
  if (count > 0) std::memcpy(out, n->data.data() + offset, count);
  return static_cast<int64_t>(count);
}

inline int64_t fs_write(void* ctx, void* file, uint64_t offset,
                        const void* data, size_t len, uint32_t* error) {
  (void)ctx;
  File* f = static_cast<File*>(file);
  if ((f->flags & pcm::kPcmShimOpenWrite) == 0) {
    set_error(error, 5);
    return -1;
  }
  Node* n = find_node(f, error);
  if (n == nullptr) return -1;
  if (n->dir) {
    set_error(error, 5);
    return -1;
  }
  if (offset + len > (1u << 24)) {
    set_error(error, 112);
    return -1;
  }
  if (n->data.size() < offset + len) n->data.resize(offset + len, '\0');
  if (len > 0) std::memcpy(&n->data[static_cast<size_t>(offset)], data, len);
  return static_cast<int64_t>(len);
}

inline int64_t fs_size(void* ctx, void* file, uint32_t* error) {
  (void)ctx;
  File* f = static_cast<File*>(file);
  Node* n = find_node(f, error);
  if (n == nullptr) return -1;
  return n->dir ? 0 : static_cast<int64_t>(n->data.size());
}

inline int fs_resize(void* ctx, void* file, uint64_t size, uint32_t* error) {
  (void)ctx;
  File* f = static_cast<File*>(file);
  if ((f->flags & pcm::kPcmShimOpenWrite) == 0) {
    set_error(error, 5);
    return 0;
  }
  Node* n = find_node(f, error);
  if (n == nullptr) return 0;
  if (n->dir) {
    set_error(error, 5);
    return 0;
  }
  n->data.resize(static_cast<size_t>(size), '\0');
  return 1;
}

inline int fs_flush(void* ctx, void* file, uint32_t* error) {
  (void)ctx;
  (void)file;
  (void)error;
  return 1;
}

inline void fs_close(void* ctx, void* file) {
  (void)ctx;
  delete static_cast<File*>(file);
}

inline int fs_stat(void* ctx, const char* path, pcm::PcmShimFileInfo* out,
                   uint32_t* error) {
  State* st = static_cast<State*>(ctx);
  auto it = st->nodes.find(host_key(st, path));
  if (it == st->nodes.end()) {
    set_error(error, 2);
    return 0;
  }
  fill_file_info(path_base(it->first), it->second, out);
  return 1;
}

inline int fs_mkdir(void* ctx, const char* path, uint32_t* error) {
  State* st = static_cast<State*>(ctx);
  const std::string key = host_key(st, path);
  if (st->nodes.count(key) != 0) {
    set_error(error, 183);
    return 0;
  }
  if (!dir_exists(st, path_parent(key))) {
    set_error(error, 3);
    return 0;
  }
  Node n;
  n.dir = true;
  n.id = st->next_id++;
  st->nodes.emplace(key, std::move(n));
  return 1;
}

inline int fs_rename(void* ctx, const char* from, const char* to,
                     uint32_t flags, uint32_t* error) {
  State* st = static_cast<State*>(ctx);
  const std::string a = host_key(st, from);
  const std::string b = host_key(st, to);
  auto it = st->nodes.find(a);
  if (it == st->nodes.end()) {
    set_error(error, 2);
    return 0;
  }
  if (a == b) return 1;
  if (!dir_exists(st, path_parent(b))) {
    set_error(error, 3);
    return 0;
  }
  if (st->nodes.count(b) != 0 && (flags & 1u) == 0) {
    set_error(error, 183);
    return 0;
  }
  if (it->second.dir) {
    std::vector<std::pair<std::string, Node>> moved;
    const std::string prefix = a + "/";
    for (auto mit = st->nodes.begin(); mit != st->nodes.end();) {
      if (mit->first == a ||
          mit->first.compare(0, prefix.size(), prefix) == 0) {
        std::string nk = b + mit->first.substr(a.size());
        moved.emplace_back(nk, std::move(mit->second));
        mit = st->nodes.erase(mit);
      } else {
        ++mit;
      }
    }
    for (auto& item : moved) st->nodes[item.first] = std::move(item.second);
    return 1;
  }
  if (st->nodes.count(b) != 0) st->nodes.erase(b);
  auto nh = st->nodes.extract(a);
  nh.key() = b;
  st->nodes.insert(std::move(nh));
  return 1;
}

inline int fs_remove(void* ctx, const char* path, uint32_t* error) {
  State* st = static_cast<State*>(ctx);
  auto it = st->nodes.find(host_key(st, path));
  if (it == st->nodes.end()) {
    set_error(error, 2);
    return 0;
  }
  if (it->second.dir) {
    set_error(error, 5);
    return 0;
  }
  st->nodes.erase(it);
  return 1;
}

inline int fs_set_times(void* ctx, void* file, uint32_t mask,
                        uint64_t creation_ms, uint64_t access_ms,
                        uint64_t write_ms, uint32_t* error) {
  (void)ctx;
  File* f = static_cast<File*>(file);
  Node* n = find_node(f, error);
  if (n == nullptr) return 0;
  if ((mask & 1u) != 0) n->creation_ms = creation_ms;
  if ((mask & 2u) != 0) n->access_ms = access_ms;
  if ((mask & 4u) != 0) n->write_ms = write_ms;
  return 1;
}

inline void* fs_find_first(void* ctx, const char* pattern,
                           pcm::PcmShimFileInfo* out, uint32_t* error) {
  State* st = static_cast<State*>(ctx);
  const std::string pat = host_key(st, pattern);
  const std::string dir = path_parent(pat);
  const std::string leaf = path_base(pat);
  Search* search = new Search();
  for (const auto& item : st->nodes) {
    if (path_parent(item.first) != dir) continue;
    if (wc_match(leaf, path_base(item.first))) {
      search->entries.push_back(item.first);
    }
  }
  if (search->entries.empty()) {
    delete search;
    set_error(error, 2);
    return nullptr;
  }
  std::sort(search->entries.begin(), search->entries.end());
  auto it = st->nodes.find(search->entries[0]);
  if (it != st->nodes.end()) {
    fill_file_info(path_base(it->first), it->second, out);
  }
  search->index = 0;
  return search;
}

inline int fs_find_next(void* ctx, void* search_ptr,
                        pcm::PcmShimFileInfo* out, uint32_t* error) {
  State* st = static_cast<State*>(ctx);
  Search* search = static_cast<Search*>(search_ptr);
  if (++search->index >= search->entries.size()) {
    set_error(error, 18);
    return 0;
  }
  auto it = st->nodes.find(search->entries[search->index]);
  if (it == st->nodes.end()) {
    set_error(error, 2);
    return 0;
  }
  fill_file_info(path_base(it->first), it->second, out);
  return 1;
}

inline void fs_find_close(void* ctx, void* search) {
  (void)ctx;
  delete static_cast<Search*>(search);
}

inline int64_t fs_current_dir(void* ctx, char* out, size_t cap) {
  const std::string& cwd = static_cast<State*>(ctx)->cwd;
  if (out == nullptr || cap < cwd.size() + 1) return -1;
  std::memcpy(out, cwd.c_str(), cwd.size() + 1);
  return static_cast<int64_t>(cwd.size());
}

}  // namespace memfs
