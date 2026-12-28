/* SPDX-License-Identifier: MIT */
// GDI+ stub shims. Object creation returns tracked tokens and drawing calls
// return Ok without changing pixels. Image load returns a blank 1x1 token and
// GdipSaveImageToFile returns Ok without writing a file. See README limits.
#include "pcm_shim_internal.hpp"

#include <cstring>
#include <mutex>
#include <new>
#include <unordered_set>

namespace pcm {
namespace {

template <typename Fn>
void* fn_addr(Fn fn) {
  return reinterpret_cast<void*>(fn);
}

constexpr int32_t kOk = 0;
constexpr int32_t kInvalidParameter = 2;
constexpr int32_t kOutOfMemory = 3;

struct GpObject {
  int32_t width = 0;
  int32_t height = 0;
};

std::mutex g_mutex;
std::unordered_set<GpObject*> g_objects;

void* new_object(int32_t w, int32_t h) {
  GpObject* o = new (std::nothrow) GpObject();
  if (o == nullptr) return nullptr;
  o->width = w;
  o->height = h;
  try {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_objects.insert(o);
  } catch (...) {
    delete o;
    return nullptr;
  }
  return o;
}

const GpObject* find_object(const void* token) {
  if (token == nullptr) return nullptr;
  std::lock_guard<std::mutex> lock(g_mutex);
  auto it = g_objects.find(const_cast<GpObject*>(static_cast<const GpObject*>(token)));
  if (it == g_objects.end()) return nullptr;
  return *it;
}

void delete_object(void* token) {
  if (token == nullptr) return;
  GpObject* found = nullptr;
  {
    std::lock_guard<std::mutex> lock(g_mutex);
    auto it = g_objects.find(static_cast<GpObject*>(token));
    if (it == g_objects.end()) return;
    found = *it;
    g_objects.erase(it);
  }
  delete found;
}

int32_t create_into(void** out, int32_t w = 0, int32_t h = 0) {
  if (out == nullptr) return kInvalidParameter;
  void* o = new_object(w, h);
  if (o == nullptr) {
    *out = nullptr;
    return kOutOfMemory;
  }
  *out = o;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdiplusStartup(uint64_t* token, const void* input,
                                         void* output) {
  (void)input;
  (void)output;
  if (token != nullptr) *token = 0x50444750ull;
  return kOk;
}

PCM_SHIM_ABI void shim_GdiplusShutdown(uint64_t token) { (void)token; }

PCM_SHIM_ABI int32_t shim_GdipCreateBitmapFromScan0(int32_t width,
                                                    int32_t height,
                                                    int32_t stride,
                                                    uint32_t format,
                                                    void* scan0,
                                                    void** bitmap) {
  (void)stride;
  (void)format;
  (void)scan0;
  if (width <= 0 || height <= 0) return kInvalidParameter;
  return create_into(bitmap, width, height);
}

PCM_SHIM_ABI int32_t shim_GdipLoadImageFromFile(const char16_t* filename,
                                                void** image) {
  (void)filename;
  return create_into(image, 1, 1);
}

PCM_SHIM_ABI int32_t shim_GdipSaveImageToFile(void* image,
                                              const char16_t* filename,
                                              const void* clsid,
                                              void* params) {
  (void)image;
  (void)filename;
  (void)clsid;
  (void)params;
  return kOk;  // no encoder is implemented; no file is written
}

PCM_SHIM_ABI int32_t shim_GdipDisposeImage(void* image) {
  delete_object(image);
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipGetImageWidth(void* image, uint32_t* width) {
  if (width == nullptr) return kInvalidParameter;
  const GpObject* o = find_object(image);
  *width = o != nullptr ? static_cast<uint32_t>(o->width) : 0u;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipGetImageHeight(void* image, uint32_t* height) {
  if (height == nullptr) return kInvalidParameter;
  const GpObject* o = find_object(image);
  *height = o != nullptr ? static_cast<uint32_t>(o->height) : 0u;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipGetImageGraphicsContext(void* image,
                                                      void** graphics) {
  const GpObject* o = find_object(image);
  const int32_t w = o != nullptr ? o->width : 0;
  const int32_t h = o != nullptr ? o->height : 0;
  return create_into(graphics, w, h);
}

PCM_SHIM_ABI int32_t shim_GdipCreateFontFamilyFromName(const char16_t* name,
                                                       void* collection,
                                                       void** family) {
  (void)name;
  (void)collection;
  return create_into(family);
}

PCM_SHIM_ABI int32_t shim_GdipCreateFont(const void* family, float em_size,
                                         int32_t style, int32_t unit,
                                         void** font) {
  (void)family;
  (void)em_size;
  (void)style;
  (void)unit;
  return create_into(font);
}

PCM_SHIM_ABI int32_t shim_GdipCreateStringFormat(int32_t attributes,
                                                 uint16_t language,
                                                 void** format) {
  (void)attributes;
  (void)language;
  return create_into(format);
}

PCM_SHIM_ABI int32_t shim_GdipCreatePath(int32_t mode, void** path) {
  (void)mode;
  return create_into(path);
}

PCM_SHIM_ABI int32_t shim_GdipCreatePen1(uint32_t color, float width,
                                         int32_t unit, void** pen) {
  (void)color;
  (void)width;
  (void)unit;
  return create_into(pen);
}

PCM_SHIM_ABI int32_t shim_GdipCreateSolidFill(uint32_t color, void** brush) {
  (void)color;
  return create_into(brush);
}

PCM_SHIM_ABI int32_t shim_GdipCreateImageAttributes(void** attrs) {
  return create_into(attrs);
}

PCM_SHIM_ABI int32_t shim_GdipDeleteBrush(void* brush) {
  delete_object(brush);
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipDeleteFont(void* font) {
  delete_object(font);
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipDeleteFontFamily(void* family) {
  delete_object(family);
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipDeleteGraphics(void* graphics) {
  delete_object(graphics);
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipDeletePath(void* path) {
  delete_object(path);
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipDeletePen(void* pen) {
  delete_object(pen);
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipDeleteStringFormat(void* format) {
  delete_object(format);
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipDisposeImageAttributes(void* attrs) {
  delete_object(attrs);
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipAddPathArc(void* path, float x, float y,
                                         float width, float height,
                                         float start, float sweep) {
  (void)path;
  (void)x;
  (void)y;
  (void)width;
  (void)height;
  (void)start;
  (void)sweep;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipAddPathBezier(void* path, float x1, float y1,
                                            float x2, float y2, float x3,
                                            float y3, float x4, float y4) {
  (void)path;
  (void)x1;
  (void)y1;
  (void)x2;
  (void)y2;
  (void)x3;
  (void)y3;
  (void)x4;
  (void)y4;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipClosePathFigure(void* path) {
  (void)path;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipDrawImageRect(void* graphics, void* image,
                                            float x, float y, float width,
                                            float height) {
  (void)graphics;
  (void)image;
  (void)x;
  (void)y;
  (void)width;
  (void)height;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipDrawImageRectRect(
    void* graphics, void* image, float dstx, float dsty, float dstwidth,
    float dstheight, float srcx, float srcy, float srcwidth, float srcheight,
    int32_t unit, void* attrs, void* callback, void* callback_data) {
  (void)graphics;
  (void)image;
  (void)dstx;
  (void)dsty;
  (void)dstwidth;
  (void)dstheight;
  (void)srcx;
  (void)srcy;
  (void)srcwidth;
  (void)srcheight;
  (void)unit;
  (void)attrs;
  (void)callback;
  (void)callback_data;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipDrawLine(void* graphics, void* pen, float x1,
                                       float y1, float x2, float y2) {
  (void)graphics;
  (void)pen;
  (void)x1;
  (void)y1;
  (void)x2;
  (void)y2;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipDrawPath(void* graphics, void* pen,
                                       void* path) {
  (void)graphics;
  (void)pen;
  (void)path;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipDrawString(void* graphics,
                                         const char16_t* text, int32_t length,
                                         const void* font,
                                         const void* layout_rect,
                                         const void* format, const void* brush) {
  (void)graphics;
  (void)text;
  (void)length;
  (void)font;
  (void)layout_rect;
  (void)format;
  (void)brush;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipFillPath(void* graphics, void* brush,
                                       void* path) {
  (void)graphics;
  (void)brush;
  (void)path;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipMeasureString(
    void* graphics, const char16_t* text, int32_t length, const void* font,
    const void* layout_rect, const void* format, void* bounding_box,
    int32_t* codepoints_fitted, int32_t* lines_filled) {
  (void)graphics;
  (void)text;
  (void)font;
  (void)layout_rect;
  (void)format;
  if (bounding_box != nullptr) std::memset(bounding_box, 0, 16);
  if (codepoints_fitted != nullptr) {
    *codepoints_fitted = length > 0 ? length : 0;
  }
  if (lines_filled != nullptr) *lines_filled = length > 0 ? 1 : 0;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipResetClip(void* graphics) {
  (void)graphics;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipResetWorldTransform(void* graphics) {
  (void)graphics;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipRotateWorldTransform(void* graphics,
                                                   float angle,
                                                   int32_t order) {
  (void)graphics;
  (void)angle;
  (void)order;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipSetClipPath(void* graphics, void* path,
                                          int32_t mode) {
  (void)graphics;
  (void)path;
  (void)mode;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipSetImageAttributesWrapMode(void* attrs,
                                                         int32_t mode,
                                                         uint32_t argb,
                                                         int32_t clamp) {
  (void)attrs;
  (void)mode;
  (void)argb;
  (void)clamp;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipSetInterpolationMode(void* graphics,
                                                   int32_t mode) {
  (void)graphics;
  (void)mode;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipSetPixelOffsetMode(void* graphics,
                                                 int32_t mode) {
  (void)graphics;
  (void)mode;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipSetSmoothingMode(void* graphics, int32_t mode) {
  (void)graphics;
  (void)mode;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipSetStringFormatAlign(void* format,
                                                   int32_t align) {
  (void)format;
  (void)align;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipSetStringFormatFlags(void* format,
                                                   int32_t flags) {
  (void)format;
  (void)flags;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipSetStringFormatLineAlign(void* format,
                                                       int32_t align) {
  (void)format;
  (void)align;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipSetStringFormatTrimming(void* format,
                                                      int32_t trimming) {
  (void)format;
  (void)trimming;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipSetTextRenderingHint(void* graphics,
                                                   int32_t hint) {
  (void)graphics;
  (void)hint;
  return kOk;
}

PCM_SHIM_ABI int32_t shim_GdipTranslateWorldTransform(void* graphics,
                                                      float dx, float dy,
                                                      int32_t order) {
  (void)graphics;
  (void)dx;
  (void)dy;
  (void)order;
  return kOk;
}

void gdiplus_cleanup_impl() {
  std::unordered_set<GpObject*> copy;
  {
    std::lock_guard<std::mutex> lock(g_mutex);
    copy.swap(g_objects);
  }
  for (GpObject* o : copy) delete o;
}

const PcmShimEntry kGdiplusEntries[] = {
    {"gdiplus!gdiplusstartup", fn_addr(&shim_GdiplusStartup)},
    {"gdiplus!gdiplusshutdown", fn_addr(&shim_GdiplusShutdown)},
    {"gdiplus!gdipcreatebitmapfromscan0",
     fn_addr(&shim_GdipCreateBitmapFromScan0)},
    {"gdiplus!gdiploadimagefromfile", fn_addr(&shim_GdipLoadImageFromFile)},
    {"gdiplus!gdipsaveimagetofile", fn_addr(&shim_GdipSaveImageToFile)},
    {"gdiplus!gdipdisposeimage", fn_addr(&shim_GdipDisposeImage)},
    {"gdiplus!gdipgetimagewidth", fn_addr(&shim_GdipGetImageWidth)},
    {"gdiplus!gdipgetimageheight", fn_addr(&shim_GdipGetImageHeight)},
    {"gdiplus!gdipgetimagegraphicscontext",
     fn_addr(&shim_GdipGetImageGraphicsContext)},
    {"gdiplus!gdipcreatefontfamilyfromname",
     fn_addr(&shim_GdipCreateFontFamilyFromName)},
    {"gdiplus!gdipcreatefont", fn_addr(&shim_GdipCreateFont)},
    {"gdiplus!gdipcreatestringformat",
     fn_addr(&shim_GdipCreateStringFormat)},
    {"gdiplus!gdipcreatepath", fn_addr(&shim_GdipCreatePath)},
    {"gdiplus!gdipcreatepen1", fn_addr(&shim_GdipCreatePen1)},
    {"gdiplus!gdipcreatesolidfill", fn_addr(&shim_GdipCreateSolidFill)},
    {"gdiplus!gdipcreateimageattributes",
     fn_addr(&shim_GdipCreateImageAttributes)},
    {"gdiplus!gdipdeletebrush", fn_addr(&shim_GdipDeleteBrush)},
    {"gdiplus!gdipdeletefont", fn_addr(&shim_GdipDeleteFont)},
    {"gdiplus!gdipdeletefontfamily", fn_addr(&shim_GdipDeleteFontFamily)},
    {"gdiplus!gdipdeletegraphics", fn_addr(&shim_GdipDeleteGraphics)},
    {"gdiplus!gdipdeletepath", fn_addr(&shim_GdipDeletePath)},
    {"gdiplus!gdipdeletepen", fn_addr(&shim_GdipDeletePen)},
    {"gdiplus!gdipdeletestringformat",
     fn_addr(&shim_GdipDeleteStringFormat)},
    {"gdiplus!gdipdisposeimageattributes",
     fn_addr(&shim_GdipDisposeImageAttributes)},
    {"gdiplus!gdipaddpatharc", fn_addr(&shim_GdipAddPathArc)},
    {"gdiplus!gdipaddpathbezier", fn_addr(&shim_GdipAddPathBezier)},
    {"gdiplus!gdipclosepathfigure", fn_addr(&shim_GdipClosePathFigure)},
    {"gdiplus!gdipdrawimagerect", fn_addr(&shim_GdipDrawImageRect)},
    {"gdiplus!gdipdrawimagerectrect",
     fn_addr(&shim_GdipDrawImageRectRect)},
    {"gdiplus!gdipdrawline", fn_addr(&shim_GdipDrawLine)},
    {"gdiplus!gdipdrawpath", fn_addr(&shim_GdipDrawPath)},
    {"gdiplus!gdipdrawstring", fn_addr(&shim_GdipDrawString)},
    {"gdiplus!gdipfillpath", fn_addr(&shim_GdipFillPath)},
    {"gdiplus!gdipmeasurestring", fn_addr(&shim_GdipMeasureString)},
    {"gdiplus!gdipresetclip", fn_addr(&shim_GdipResetClip)},
    {"gdiplus!gdipresetworldtransform",
     fn_addr(&shim_GdipResetWorldTransform)},
    {"gdiplus!gdiprotateworldtransform",
     fn_addr(&shim_GdipRotateWorldTransform)},
    {"gdiplus!gdipsetclippath", fn_addr(&shim_GdipSetClipPath)},
    {"gdiplus!gdipsetimageattributeswrapmode",
     fn_addr(&shim_GdipSetImageAttributesWrapMode)},
    {"gdiplus!gdipsetinterpolationmode",
     fn_addr(&shim_GdipSetInterpolationMode)},
    {"gdiplus!gdipsetpixeloffsetmode",
     fn_addr(&shim_GdipSetPixelOffsetMode)},
    {"gdiplus!gdipsetsmoothingmode", fn_addr(&shim_GdipSetSmoothingMode)},
    {"gdiplus!gdipsetstringformatalign",
     fn_addr(&shim_GdipSetStringFormatAlign)},
    {"gdiplus!gdipsetstringformatflags",
     fn_addr(&shim_GdipSetStringFormatFlags)},
    {"gdiplus!gdipsetstringformatlinealign",
     fn_addr(&shim_GdipSetStringFormatLineAlign)},
    {"gdiplus!gdipsetstringformattrimming",
     fn_addr(&shim_GdipSetStringFormatTrimming)},
    {"gdiplus!gdipsettextrenderinghint",
     fn_addr(&shim_GdipSetTextRenderingHint)},
    {"gdiplus!gdiptranslateworldtransform",
     fn_addr(&shim_GdipTranslateWorldTransform)},
};

}  // namespace

void pcm_shim_gdiplus_cleanup() { gdiplus_cleanup_impl(); }

const PcmShimEntry* pcm_shim_gdiplus_entries(size_t* count) {
  if (count != nullptr) {
    *count = sizeof(kGdiplusEntries) / sizeof(kGdiplusEntries[0]);
  }
  return kGdiplusEntries;
}

}  // namespace pcm
