# GDB extension for LuaJIT post-mortem analysis.
# To use, just put 'source <path-to-repo>/src/luajit-gdb.py' in gdb.

import re
import gdb
import sys
import itertools

def log(msg):
    gdb.write(msg + '\n')
    pass

# make script compatible with the ancient Python {{{

LEGACY = re.match(r'^2\.', sys.version)

if LEGACY:
    CONNECTED = False
    int = long
    range = xrange

# }}}

gtype_cache = {}

def gtype(typestr):
    global gtype_cache
    if typestr in gtype_cache:
        return gtype_cache[typestr]

    m = re.match(r'((?:(?:struct|union) )?\S*)\s*[*]', typestr)

    gtype = gdb.lookup_type(typestr) if m is None \
        else gdb.lookup_type(m.group(1)).pointer()

    gtype_cache[typestr] = gtype
    return gtype

def cast(typestr, val):
    return gdb.Value(val).cast(gtype(typestr))

def lookup(symbol):
    variable, _ = gdb.lookup_symbol(symbol)
    return variable.value() if variable else None

def parse_arg(arg):
    if not arg:
        return None

    ret = gdb.parse_and_eval(arg)

    if not ret:
        raise gdb.GdbError('table argument empty')

    return ret

def tou64(val):
    return cast('uint64_t', val) & 0xFFFFFFFFFFFFFFFF

def tou32(val):
    return cast('uint32_t', val) & 0xFFFFFFFF

def i2notu32(val):
    return ~int(val) & 0xFFFFFFFF

def strx64(val):
    return re.sub('L?$', '',
                  hex(int(cast('uint64_t', val) & 0xFFFFFFFFFFFFFFFF)))

# Types {{{

LJ_T = {
    'NIL'     : i2notu32(0),
    'FALSE'   : i2notu32(1),
    'TRUE'    : i2notu32(2),
    'LIGHTUD' : i2notu32(3),
    'STR'     : i2notu32(4),
    'UPVAL'   : i2notu32(5),
    'THREAD'  : i2notu32(6),
    'PROTO'   : i2notu32(7),
    'FUNC'    : i2notu32(8),
    'TRACE'   : i2notu32(9),
    'CDATA'   : i2notu32(10),
    'TAB'     : i2notu32(11),
    'UDATA'   : i2notu32(12),
    'NUMX'    : i2notu32(13),
}

def typenames(value):
    return {
        LJ_T[k]: 'LJ_T' + k for k in LJ_T.keys()
    }.get(int(value), 'LJ_TINVALID')

# }}}

# Frames {{{

FRAME_TYPE = 0x3
FRAME_P = 0x4
FRAME_TYPEP = FRAME_TYPE | FRAME_P

FRAME = {
    'LUA': 0x0,
    'C': 0x1,
    'CONT': 0x2,
    'VARG': 0x3,
    'LUAP': 0x4,
    'CP': 0x5,
    'PCALL': 0x6,
    'PCALLH': 0x7,
}

def frametypes(ft):
    return {
        FRAME['LUA']  : 'L',
        FRAME['C']    : 'C',
        FRAME['CONT'] : 'M',
        FRAME['VARG'] : 'V',
    }.get(ft, '?')

def bc_a(ins):
    return (ins >> 8) & 0xff

def frame_ftsz(framelink):
    return cast('ptrdiff_t', framelink['ftsz'] if LJ_FR2 \
        else framelink['fr']['tp']['ftsz'])

def frame_pc(framelink):
    return cast('BCIns *', frame_ftsz(framelink)) if LJ_FR2 \
        else mref('BCIns *', framelink['fr']['tp']['pcr'])

def frame_prevl(framelink):
    return framelink - (1 + LJ_FR2 + bc_a(frame_pc(framelink)[-1]))

def frame_ispcall(framelink):
    return (frame_ftsz(framelink) & FRAME['PCALL']) == FRAME['PCALL']

def frame_sized(framelink):
    return (frame_ftsz(framelink) & ~FRAME_TYPEP)

def frame_prevd(framelink):
    return cast('TValue *', cast('char *', framelink) - frame_sized(framelink))

def frame_type(framelink):
    return frame_ftsz(framelink) & FRAME_TYPE

def frame_typep(framelink):
    return frame_ftsz(framelink) & FRAME_TYPEP

def frame_islua(framelink):
    return frametypes(int(frame_type(framelink))) == 'L' \
        and int(frame_ftsz(framelink)) > 0

def frame_gc(framelink):
    return gcval(framelink - 1) if LJ_FR2 else gcref(framelink['fr']['func'])

def frame_func(framelink):
    return frame_gc(framelink)['fn']

def frame_prev(framelink):
    return frame_prevl(framelink) if frame_islua(framelink) \
        else frame_prevd(framelink)

def frame_sentinel(L):
    return mref('TValue *', L['stack']) + LJ_FR2

# }}}

# Const {{{

LJ_64 = None
LJ_GC64 = None
LJ_FR2 = None
LJ_DUALNUM = None

LJ_GCVMASK = ((1 << 47) - 1)
LJ_TISNUM = None
LJ_TISGCV = LJ_T['STR'] + 1
PADDING = None

# These constants are meaningful only for 'LJ_64' mode.
LJ_LIGHTUD_BITS_SEG = 8
LJ_LIGHTUD_BITS_LO = 47 - LJ_LIGHTUD_BITS_SEG
LIGHTUD_SEG_MASK = (1 << LJ_LIGHTUD_BITS_SEG) - 1
LIGHTUD_LO_MASK = (1 << LJ_LIGHTUD_BITS_LO) - 1

# }}}

def itype(o):
    return cast('uint32_t', o['it64'] >> 47) if LJ_GC64 else o['it']

def mref(typename, obj):
    return cast(typename, obj['ptr64'] if LJ_GC64 else obj['ptr32'])

uintptr_t = gdb.lookup_type('uintptr_t')
gcobjptr_t = gdb.lookup_type('GCobj').pointer()
def gcref2(obj):
    return obj['gcptr32'].cast(uintptr_t).cast(gcobjptr_t)

def gcrefu(obj):
    return obj['gcptr64'] if LJ_GC64 else obj['gcptr32']

def gcref(obj):
    return cast('GCobj *', obj['gcptr64'] if LJ_GC64
        else cast('uintptr_t', obj['gcptr32']))

def gcval(obj):
    return cast('GCobj *', obj['gcptr64'] & LJ_GCVMASK if LJ_GC64
        else cast('uintptr_t', obj['gcptr32']))

def gcnext(obj):
    return gcref(obj)['gch']['nextgc']

LJ_GC_WHITE0 = 0x01
LJ_GC_WHITE1 = 0x02
LJ_GC_BLACK = 0x04
LJ_GC_WHITES = LJ_GC_WHITE0 | LJ_GC_WHITE1
LJ_GC_COLORS = LJ_GC_WHITES | LJ_GC_BLACK

def iswhite(obj):
    return obj['gch']['marked'] & LJ_GC_WHITES

def isblack(obj):
    return obj['gch']['marked'] & LJ_GC_BLACK

def isgray(obj):
    return not (obj['gch']['marked'] & LJ_GC_COLORS)

def otherwhite(g):
    return g['gc']['currentwhite'] ^ LJ_GC_WHITES

def isdead(g, obj):
    return obj['gch']['marked'] & otherwhite(g) & LJ_GC_WHITES

def ffid(self):
    return self._o['c']['ffid']

#define isluafunc(fn)	((fn)->c.ffid == FF_LUA)
#define iscfunc(fn)	((fn)->c.ffid == FF_C)
#define isffunc(fn)	((fn)->c.ffid > FF_C)
#define funcproto(fn) \
#   check_exp(isluafunc(fn), (GCproto *)(mref((fn)->l.pc, char)-sizeof(GCproto)))
#define sizeCfunc(n)	(sizeof(GCfuncC)-sizeof(TValue)+sizeof(TValue)*(n))
#define sizeLfunc(n)	(sizeof(GCfuncL)-sizeof(GCRef)+sizeof(GCRef)*(n))

def isluafunc(fn):
    return fn['c']['ffid'] == self.FF_LUA

def iscfunc(self):
    return self.ffid() == self.FF_C

def isffunc(self):
    return self.ffid() > self.FF_C

def env(self):
    return self._o['c']['env']

def nupvalues(self):
    return self._o['c']['nupvalues']

def funcproto(self):
    return funcproto(self._o['l'])


def L(L=None):
    # lookup a symbol for the main coroutine considering the host app
    # XXX Fragile: though the loop initialization looks like a crap but it
    # respects both Python 2 and Python 3.
    for l in [ L ] + list(map(lambda l: lookup(l), (
        # LuaJIT main coro (see luajit/src/luajit.c)
        'globalL',
        # Tarantool main coro (see tarantool/src/lua/init.h)
        'tarantool_L',
        # TODO: Add more
    ))):
        if l:
            return cast('lua_State *', l)

def G(L):
    return mref('global_State *', L['glref'])

def J(g):
    typeGG = gtype('GG_State')

    return cast('jit_State *', int(cast('char *', g))
        - int(typeGG['g'].bitpos / 8)
        + int(typeGG['J'].bitpos / 8)
    )

def vm_state(g):
    return {
        i2notu32(0): 'INTERP',
        i2notu32(1): 'LFUNC',
        i2notu32(2): 'FFUNC',
        i2notu32(3): 'CFUNC',
        i2notu32(4): 'GC',
        i2notu32(5): 'EXIT',
        i2notu32(6): 'RECORD',
        i2notu32(7): 'OPT',
        i2notu32(8): 'ASM',
    }.get(int(tou32(g['vmstate'])), 'TRACE')

def gc_state(g):
    return {
        0: 'PAUSE',
        1: 'PROPAGATE',
        2: 'ATOMIC',
        3: 'SWEEPSTRING',
        4: 'SWEEP',
        5: 'FINALIZE',
        6: 'LAST',
    }.get(int(g['gc']['state']), 'INVALID')

def jit_state(g):
    return {
        0:    'IDLE',
        0x10: 'ACTIVE',
        0x11: 'RECORD',
        0x12: 'START',
        0x13: 'END',
        0x14: 'ASM',
        0x15: 'ERR',
    }.get(int(J(g)['state']), 'INVALID')

def tvisint(o):
    return LJ_DUALNUM and itype(o) == LJ_TISNUM

def tvisnumber(o):
    return itype(o) <= LJ_TISNUM

def tvislightud(o):
    if LJ_64 and not LJ_GC64:
        return (cast('int32_t', itype(o)) >> 15) == -2
    else:
        return itype(o) == LJ_T['LIGHTUD']

def tvisgcv(o):
    return (itype(o) - LJ_TISGCV) > (LJ_T['NUMX'] - LJ_TISGCV)

def tviswhite(o):
    return tvisgcv(o) and iswhite(gcval(o))

def tvref(r):
    return mref('TValue *', r)


def strdata(obj):
    # String is printed with pointer to it, thanks to gdb. Just strip it.
    try:
        return str(cast('char *', cast('GCstr *', obj) + 1))[len(PADDING):]
    except UnicodeEncodeError:
        return "<luajit-gdb: error occured while rendering non-ascii slot>"

def itypemap(o):
    if LJ_64 and not LJ_GC64:
        return LJ_T['NUMX'] if tvisnumber(o)       \
            else LJ_T['LIGHTUD'] if tvislightud(o) \
            else itype(o)
    else:
        return LJ_T['NUMX'] if tvisnumber(o) else itype(o)

def funcproto(func):
    assert(func['ffid'] == 0)

    return cast('GCproto *',
        mref('char *', func['pc']) - gdb.lookup_type('GCproto').sizeof)


class GCList(object):
    def __init__(self, r):
        log('GCList.__init__: r={}'.format(r))
        self.r = r

    def __iter__(self):
        r = self.r
        while gcref(r) != 0x0:
            yield r
            r = gcnext(r)

import bisect

class SortedList(object):
    def __init__(self, key):
        self.__key = key
        self.__keys = None
        self.__objects = None

    def insert(self, o):
        key = self.__key(o)
        i = bisect.bisect(self.__keys, key)
        if i != len(self) and self.__keys[i] == key:
            return self.__objects[i]
        self.__keys.insert(i, key)
        self.__objects.insert(i, o)
        return o

    def get(self, o):
        key = self.__key(o)
        i = bisect.bisect(self.__keys, key)
        if i != len(self) and self.__keys[i] == key:
            return self.__objects[i]
        return self.__objects[i]


class GCObj(object):
    gct_tab = i2notu32(LJ_T['TAB'])
    gcotypes = None

    @staticmethod
    def gco2str(o): return o['str']

    @staticmethod
    def gco2uv(o): return o['uv']

    @staticmethod
    def gco2pt(o): return o['pt']

    @staticmethod
    def gco2fn(o): return o['fn']

    @staticmethod
    def gco2cd(o): return o['cd']

    @staticmethod
    def gco2tab(o): return o['tab']

    @staticmethod
    def gco2ud(o): return o['ud']

    @staticmethod
    def tabref(r):
        return gcref(r)['tab'].address

    @staticmethod
    def strref(r):
        return gcref(r)['str'].address

    @classmethod
    def from_gcref(cls, r):
        if gcotypes is None:
            gcotypes = {
                LJ_T['NIL']     : None,
                LJ_T['FALSE']   : None,
                LJ_T['TRUE']    : None,
                LJ_T['LIGHTUD'] : None,
                LJ_T['STR']     : None,
                LJ_T['UPVAL']   : None,
                LJ_T['THREAD']  : (GCThread, cls.gco2th),
                LJ_T['PROTO']   : (GCProto, cls.gco2pt),
                LJ_T['FUNC']    : GCFunc,
                LJ_T['TRACE']   : (GCTrace, cls.gco2th),
                LJ_T['CDATA']   : None,
                LJ_T['TAB']     : (GCTab, cls.gco2tab),
                LJ_T['UDATA']   : (GCUData, cls.gco2ud),
            }
        gct = gcref(r)['gch']['gct']
        gcotype, gco2type = gcotypes.get(gct)
        return gcotype(gco2type(gcref(r)))

    def __init__(self, o):
        self._o = o
        self.__marked = o['marked']
        self.__gclist = None

    def setgcnext(self, o):
        self.__gclist = o

    @property
    def marked(self):
        return self.__marked

    def iswhite(self):
        return self.marked & GCState.LJ_GC_WHITES

    def isblack(self):
        return self.marked & GCState.LJ_GC_BLACK

    def isgray(self):
        return not (self.marked & GCState.LJ_GC_COLORS)

    def white2gray(self):
        self.marked &= ~GCState.LJ_GC_WHITES

    def gray2black(self):
        self.marked |= GCState.LJ_GC_BLACK

    def isdead(self, gc):
        return self.marked & gc.otherwhite() & GCState.LJ_GC_WHITES

    def traverse(self):
        pass


class GCTab(GCObj):
    def __init__(self, r):
        super(GCObj, self).__init__(r)

    def traverse(self, s): # gc_traverse_tab
        keys = None
        values = None
        for key in keys:
            pass


class GCFunc(GCObj):
    FF_LUA = 0
    FF_C = 1
    cgproto_type = gtype('GCproto')

    def __init__(self, r):
        super(GCFunc, self).__init__(r)

    def traverse(self, gs): # gc_traverse_func
        gs.markobj(tabref(self.env()))
        if self.isluafunc():
            proto = self.funcproto()
            assert self.nupvalues() <= proto['sizeuv']
            gs.markobj(proto)
            for i in range(0, self.nupvalues()):
                gs.markobj(gcref(self._o['l']['uvptr'] + i)['uv'])
        else:
            for i in range(0, self.nupvalues()):
                gs.marktv(self._o['c']['upvalue'] + i)
        return sizeLfunc((MSize)fn->l.nupvalues) if self.isluafunc() \
                else sizeCfunc((MSize)fn->c.nupvalues);

    def ffid(self):
        return self._o['c']['ffid']

    def isluafunc(self):
        return self.ffid() == self.FF_LUA
    
    def iscfunc(self):
        return self.ffid() == self.FF_C

    def isffunc(self):
        return self.ffid() > self.FF_C

    def env(self):
        return self._o['c']['env']

    def nupvalues(self):
        return self._o['c']['nupvalues']

    def funcproto(self):
        return funcproto(self._o['l'])


class GCProto(GCObj):
    def __init__(self, r):
        super(GCProto, self).__init__(r)

    def traverse(self, gs): # gc_traverse_proto
        self.chunkname().white2gray()
        for i in range(-self._o['sizekgc'], 0):
            gs.markobj(self.proto_kgc(i))
        self._o['trace'] and gs.marktrace(self._o['trace'])
        return self._o['sizept']

    def proto_kgc(self, idx):
        gcref(mref('GCRef *', self._o['k'])[idx])

    def chunkname(self): # proto_chunkname
        return strref(self._o['chunkname'])

class GCUpval(GCObj):
    def uvval(self):
        return mref((uv_)->v, TValue)


class GCTrace(GCObj):
    REF_TRUE = gdb.parse_and_eval('REF_TRUE')
    IR_KGC = gdb.parse_and_eval('IR_KGC')
    IR_KNULL = gdb.parse_and_eval('IR_KNULL')

    IRT_NUM = gdb.parse_and_eval('IRT_NUM')
    IRT_I64 = gdb.parse_and_eval('IRT_I64')
    IRT_U64 = gdb.parse_and_eval('IRT_U64')
    IRT_P64 = gdb.parse_and_eval('IRT_P64')
    IRT_LIGHTUD = gdb.parse_and_eval('IRT_LIGHTUD')

    IRT_IS64 = (1<<IRT_NUM)|(1<<IRT_I64)|(1<<IRT_U64)|(1<<IRT_P64)|(1<<IRT_LIGHTUD)

    IRT_TYPE = gdb.parse_and_eval('IRT_TYPE')

    def traverse(self, gs): # gc_traverse_trace
        if self._o['traceno'] == 0:
            return
        for ref in range(self._o['nk'], self.REF_TRUE):
            ir = self._o['ir'] + ref
            if ir['o'] == self.IR_KGC:
                gs.markobj(self.ir_kgc(ir))
            if self.irt_is64(ir['t']) and ir['o'] != self.IR_KNULL:
                ref += 1
        self._o['link'] and gs.marktrace(self._o['link'])
        self._o['nextroot'] and gs.marktrace(self._o['nextroot'])
        self._o['nextside'] and gs.marktrace(self._o['nextside'])
        gs.markobj(gcref(self._o['startpt']))

    @staticmethod
    def ir_kgc(ir):
        return gcref(ir[LJ_GC64]['gcr'])

    @classmethod
    def irt_is64(cls, t):
        return (cls.IRT_IS64 >> cls.irt_type(t)) & 1

    @classmethod
    def irt_type(cls, t):
        return t['irt'] & cls.IRT_TYPE

class GCThread(GCObj):
    def __traverse_frames(self, gc): # gc_traverse_frames
        top = self._o['top'] - 1
        bot = tvref(self._o['stack'])
        # Note: extra vararg frame not skipped, marks function twice (harmless).

        for frame, frametop in frames(self._o):
            fn = frame_func(frame)
            ftop = frame
            if isluafunc(fn):
                ftop += funcproto(fn)['framesize']
            if ftop > top:
                top = ftop
            if not LJ_FR2:
                gc.markobj(fn) # Need to mark hidden function (or L).
        top += 1 # Correct bias of -1 (frame == base-1).
        if top > tvref(self._o['maxstack']):
            top = tvref(self._o['maxstack'])
        return top - bot # Return minimum needed stack size.

        for frame = th->base-1; frame > bot+LJ_FR2; frame = frame_prev(frame):
            GCfunc *fn = frame_func(frame);
            TValue *ftop = frame;
            if isluafunc(fn):
                ftop += funcproto(fn)->framesize
            if ftop > top:
                top = ftop
            if (!LJ_FR2):
                gs.markobj(fn)  /* Need to mark hidden function (or L). */
        top++; # Correct bias of -1 (frame == base-1).
        if top > tvref(self._o['maxstack']):
            top = tvref(self._o['maxstack'])
        return top - bot # Return minimum needed stack size.

    def traverse(self, gc): # gc_traverse_thread
        TValue *o
        top = self._o['top']
        for o = tvref(self._o['stack'])+1+LJ_FR2; o < top; o++:
            gc.marktv(o)
        if gc['state'] == GCState.GCSatomic:
            top = tvref(self._o['stack']) + self._o['stacksize']
            for (; o < top; o++): # Clear unmarked slots.
                setnilV(o)
        gc.markobj(tabref(self._o['env']))
        lj_state_shrinkstack(th, self.__traverse_frames(gc))
        return sizeof(lua_State) + sizeof(TValue) * self._o['stacksize']


class GCState(object):
    GCSpause = gdb.parse_and_eval('GCSpause')
    GCSpropagate = gdb.parse_and_eval('GCSpropagate')
    GCSatomic = gdb.parse_and_eval('GCSatomic')
    GCSsweepstring = gdb.parse_and_eval('GCSsweepstring')
    GCSsweep = gdb.parse_and_eval('GCSsweep')
    GCSfinalize = gdb.parse_and_eval('GCSfinalize')

    LJ_GC_WHITE0 = 0x01
    LJ_GC_WHITE1 = 0x02
    LJ_GC_BLACK = 0x04
#define LJ_GC_FINALIZED	0x08
#define LJ_GC_WEAKKEY	0x08
#define LJ_GC_WEAKVAL	0x10
#define LJ_GC_CDATA_FIN	0x10
#define LJ_GC_FIXED	0x20
#define LJ_GC_SFIXED	0x40

    LJ_GC_WHITES = LJ_GC_WHITE0 | LJ_GC_WHITE1
    LJ_GC_COLORS = LJ_GC_WHITES | LJ_GC_BLACK
#define LJ_GC_WEAK	(LJ_GC_WEAKKEY | LJ_GC_WEAKVAL)

    GCROOT_MAX = gdb.parse_and_eval('GCROOT_MAX')

    @classmethod
    def gcroots(cls, g):
        for i in range(0, cls.GCROOT_MAX):
            o = gcref(g['gcroot'][i])
            if o != 0:
                yield o

    def __init__(self, gc):
        self.__gc = gc
        self.__state = gc['state']
        self.__gray = None
        self.__grayl = SortedList()
        self.__currentwhite = gc['currentwhite']

    def otherwhite(self):
        return self.__currentwhite ^ self.LJ_GC_WHITES

    def markobj(self, o): # gc_markobj
        if iswhite(o):
            self.mark(o)

    def marktv(self, tv): # gc_marktv
        assert not tvisgcv(tv) or (~itype(tv) == gcval(tv)['gch']['gct'])
        if tviswhite(tv):
            self.mark(gcval(tv))

    # wrap 'mark'
    def mark(self, o):
        assert iswhite(o) and not isdead(g, o)
        o = self.__grayl.insert(GCObj(o))
        self.__mark(o)

    def __mark(self, o): # gc_mark
        gct = o['gch']['gct']
        o.white2gray()
        if gct == LJ_T['UDATA']:
            mt = tabref(GCObj.gco2ud(o)['metatable'])
            o.gray2black()
            if mt:
                self.markobj(mt)
            self.markobj(tabref(GCObj.gco2ud(o)['env']))
        elif gct == LJ_T['UPVAL']:
            uv = GCObj.gco2uv(o)
            self.marktv(uvval(uv))
            if uv['closed']:
                o.gray2black()
        elif gct != LJ_T['STR'] and gct != LJ_T['CDATA']:
            assert gct in [
                LJ_T['FUNC'],
                LJ_T['TAB'],
                LJ_T['THREAD'],
                LJ_T['PROTO'],
                LJ_T['TRACE'],
            ]
            o.setgcnext(self.__grayl)
            self.__grayl = o

    # def marktrace(traceno):
    #     o = obj2gco(traceref(G2J(g), traceno))
    #     assert traceno != G2J(g)->cur.traceno
    #     if o.iswhite():
    #         o.white2gray()
    #         setgcrefr(o->gch.gclist, g->gc.gray)
    #         setgcref(g->gc.gray, o)

    def mark_gcroot(self, g):
        for o in self.gcroots(g):
            self.markobj(o)

    def mark_start(self, g):
        self.__gray = None
        self.__grayagain = None
        self.__weak = None
        self.markobj(mainthread(g))
        self.markobj(tabref(mainthread(g)->env))
        self.marktv(&g->registrytv)
        self.mark_gcroot(g);
        self.__state = self.GCSpropagate

    def propagatemark(self):
        GCobj *o = gcref(g->gc.gray);
        gct = o['gch']['gct']
        assert isgray(o)
        gray2black(o);
        setgcrefr(g->gc.gray, o->gch.gclist);  /* Remove from gray list. */
        self.__gray = o.gclist
        return o.traverse()

        if (LJ_LIKELY(gct == ~LJ_TTAB)) {
            GCtab *t = gco2tab(o);
            if (gc_traverse_tab(g, t) > 0)
            black2gray(o);  /* Keep weak tables gray. */
            return sizeof(GCtab) + sizeof(TValue) * t->asize +
                    (t->hmask ? sizeof(Node) * (t->hmask + 1) : 0);
        } else if (LJ_LIKELY(gct == ~LJ_TFUNC)) {
            GCfunc *fn = gco2func(o);
            gc_traverse_func(g, fn);
            return isluafunc(fn) ? sizeLfunc((MSize)fn->l.nupvalues) :
                    sizeCfunc((MSize)fn->c.nupvalues);
        } else if (LJ_LIKELY(gct == ~LJ_TPROTO)) {
            GCproto *pt = gco2pt(o);
            gc_traverse_proto(g, pt);
            return pt->sizept;
        } else if (LJ_LIKELY(gct == ~LJ_TTHREAD)) {
            lua_State *th = gco2th(o);
            setgcrefr(th->gclist, g->gc.grayagain);
            setgcref(g->gc.grayagain, o);
            black2gray(o);  /* Threads are never black. */
            gc_traverse_thread(g, th);
            return sizeof(lua_State) + sizeof(TValue) * th->stacksize;
        } else {
        #if LJ_HASJIT
            GCtrace *T = gco2trace(o);
            gc_traverse_trace(g, T);
            return ((sizeof(GCtrace)+7)&~7) + (T->nins-T->nk)*sizeof(IRIns) +
            T->nsnap*sizeof(SnapShot) + T->nsnapmap*sizeof(SnapEntry);
        #else
            lua_assert(0);
            return 0;
        #endif
        }
        pass

    @classmethod
    def sweep(self, p): # gc_sweep
        # Mask with other white and LJ_GC_FIXED. Or LJ_GC_SFIXED on shutdown.
        ow = self.otherwhite()
        GCobj *o;
        while (o = gcref(*p)) != NULL:
            if o->gch.gct == ~LJ_TTHREAD: # Need to sweep open upvalues, too.
                self.sweep(g, &gco2th(o)->openupval)
            if (o->gch.marked ^ LJ_GC_WHITES) & ow: # Black or current white?
                assert not isdead(g, o) or (o->gch.marked & LJ_GC_FIXED)
                makewhite(g, o)  # Value is alive, change to the current white.
                p = &o->gch.nextgc
            else: # Otherwise value is dead, free it.
                assert isdead(g, o) or ow == LJ_GC_SFIXED
                setgcrefr(*p, o->gch.nextgc)
                if o == gcref(g->gc.root):
                    setgcrefr(g->gc.root, o->gch.nextgc) # Adjust list anchor.
                gc_freefunc[o->gch.gct - ~LJ_TSTR](g, o)
        return p

    def onestep(self, gc_state): # gc_onestep
        g = G(L)
        gc = g['gc']

        if gc_state == self.GCSpause:
            return self.mark_start(g)
        
        elif gc_state == self.GCSpropagate:
            if gcref(g->gc.gray) != NULL:
                return propagatemark(g); # Propagate one gray object.
            return self.GCSatomic # End of mark phase.
        
        elif gc_state == self.GCSatomic:
            if tvref(g->jit_base): # Don't run atomic phase on trace.
                return LJ_MAX_MEM
            self.atomic(g, L)
            g->gc.sweepstr = 0;
        #if LUAJIT_SMART_STRINGS
            g->strbloom.next[0] = 0;
            g->strbloom.next[1] = 0;
        #endif
            return self.GCSsweepstring

        elif gc_state == self.GCSsweepstring:
            GCSize old = g->gc.total;
            gc_sweep_str_chain(g, &g->strhash[g->gc.sweepstr++]);  /* Sweep one chain. */
            if g->gc.sweepstr > g->strmask:
                g->gc.state = GCSsweep;  /* All string hash chains sweeped. */
            #if LUAJIT_SMART_STRINGS
                g->strbloom.cur[0] = g->strbloom.next[0];
                g->strbloom.cur[1] = g->strbloom.next[1];
            #endif
            lua_assert(old >= g->gc.total);
            g->gc.estimate -= old - g->gc.total;
            return GCSWEEPCOST

        elif gc_state == self.GCSsweep:
            GCSize old = g->gc.total;
            setmref(g->gc.sweep, gc_sweep(g, mref(g->gc.sweep, GCRef), GCSWEEPMAX));
            lua_assert(old >= g->gc.total);
            g->gc.estimate -= old - g->gc.total;
            if (gcref(*mref(g->gc.sweep, GCRef)) == NULL):
                if (g->strnum <= (g->strmask >> 2) && g->strmask > LJ_MIN_STRTAB*2-1)
                lj_str_resize(L, g->strmask >> 1);  /* Shrink string table. */
                if (gcref(g->gc.mmudata)) {  /* Need any finalizations? */
                g->gc.state = GCSfinalize;
            #if LJ_HASFFI
                g->gc.nocdatafin = 1;
            #endif
            else:  /* Otherwise skip this phase to help the JIT. */
                g->gc.state = GCSpause;  /* End of GC cycle. */
                g->gc.debt = 0;
            return GCSWEEPMAX*GCSWEEPCOST

        elif gc_state == self.GCSfinalize:
            if gcref(g->gc.mmudata) != NULL:
                if (tvref(g->jit_base))  /* Don't call finalizers on trace. */
                    return LJ_MAX_MEM;
                gc_finalize(L);  /* Finalize one userdata object. */
                if (g->gc.estimate > GCFINALIZECOST)
                    g->gc.estimate -= GCFINALIZECOST;
                return GCFINALIZECOST;
        #if LJ_HASFFI
            if !g->gc.nocdatafin:
                lj_tab_rehash(L, ctype_ctsG(g)->finalizer);
        #endif
            g->gc.state = GCSpause;  /* End of GC cycle. */
            g->gc.debt = 0
            return 0
        else:
            lua_assert(0);
            return 0

    def fullgc(self): # lj_gc_fullgc
        gc_state = self.__gc['state']
        if gc_state <= self.GCSatomic:
            setmref(g->gc.sweep, &g->gc.root) # Sweep everything (preserving it).
            setgcrefnull(g->gc.gray) # Reset lists from partial propagation.
            setgcrefnull(g->gc.grayagain)
            setgcrefnull(g->gc.weak)
            gc_state = self.GCSsweepstring
            self.__gc['sweepstr'] = 0

        while gc_state == self.GCSsweepstring or gc_state == self.GCSsweep:
            gc_state = self.onestep(gc_state) # Finish sweep.
        assert gc_state == self.GCSfinalize or gc_state == self.GCSpause

        # Now perform a full GC.
        self.__state = self.onestep(self.GCSpause)
        while self.gc_state != self.GCSpause:
            gc_state = self.onestep(gc_state)


def gctraverse(g):
    gc = g['gc']
    stats = [ '{key}: {value}'.format(key = f, value = gc[f]) for f in (
        'total', 'threshold', 'debt', 'estimate', 'stepmul', 'pause'
    ) ]

    # Duplicate objects list to be able to modify
    root = gc['root']
    s = SortedList(gcrefu)
    for r in GCList(root):
        s.insert(r)

    # dfksd = klsdfj
    # for r in s:
    #     r.traverse


    stats += [ 'sweepstr: {sweepstr}/{strmask}'.format(
        sweepstr = gc['sweepstr'],
        # String hash mask (size of hash table - 1).
        strmask = g['strmask'] + 1,
    ) ]

    # stats += [ '{key}: {number} objects'.format(
    #     key = stat,
    #     number = handler(gc[stat])
    # ) for stat, handler in gclen.items() ]

    for stat, handler in gclen.items():
        number, distrib = handler(gc[stat])
        stats.append('{key}: {number} objects:\n\t{distrib}'.format(
            key = stat,
            number = number,
            distrib = '\n\t'.join(distrib),
        ))

    return '\n'.join(map(lambda s: '\t' + s, stats))


def gcobjects(start, end=0x0):
    r = start
    count = 0
    while gcref(r) != end:
        if not count % 100000:
            log('count={}'.format(count))
        if count > 50000:
            break
        count += 1
        yield r
        r = gcnext(r)

distrib_tab_bounds = [0, 1, 2, 3, 10, 100, 1000]
distrib_tab_bounds.sort()
def map_size_to_bound(size):
    for bound in distrib_tab_bounds:
        if size <= bound:
            return bound
    return bound + 1


class GCDetector(object):
    def __init__(self, name, bucket_mapper):
        self.__name = name
        self.__bucket_mapper = bucket_mapper
        self.__buckets = {}

    @property
    def name(self):
        return self.__name

    @property
    def buckets(self):
        return self.__buckets

    def detect(self, r):
        bucket = self.__bucket_mapper(r)
        if bucket is None:
            return
        n = self.__buckets.setdefault(bucket, 0) + 1
        self.__buckets[bucket] = n

    # def __str__(self):
    #     s = str()
    #     for gct in sorted(self.buckets.keys()):
    #         s += ib_stat.append('{gct}: {num_gct}'.format(
    #             gct = typenames(i2notu32(gct)),
    #             num_gct = distrib[gct],
    #         ))


class GCDistribution(object):
    gct_tab = i2notu32(LJ_T['TAB'])

    def map_size_to_bound(size, bounds):
        for bound in bounds:
            if size <= bound:
                return bound
        return bound + 1

    def __init__(self, gclist, obj_limit=None, tab_bounds=None):
        self.gclist = gclist
        self.tab_bounds = tab_bounds

        self.buckets_by_gct = {}
        self.buckets_by_tabsize = {}

        if obj_limit is not None:
            gclist = itertools.islice(gclist, obj_limit)

        gcdetectors = []
        gcdetectors.append(GCDetector('objects', lambda gco: int(gco['gch']['gct'])))
        if self.tab_bounds is not None:
            self.tab_bounds.sort()

            def bucket_by_tabsize(gco):
                if gco['gch']['gct'] != self.gct_tab:
                    return None
                tabsize = int(gco['tab']['asize'])
                lower_bound = 0
                for bound in self.tab_bounds:
                    if tabsize <= bound:
                        return '{}-{}'.format(lower_bound, bound) if lower_bound != bound else bound
                return '{}+'.format(bound)

            gcdetectors.append(GCDetector('table sizes', bucket_by_tabsize))

        for r in gclist:
            gco = gcref(r)
            for d in gcdetectors:
                d.detect(gco)
            count += 1
            if not count % 100000:
                log('[{}]={}'.format(count, gco))

    def __str__(self):
        pass

def gcdistrib(root, end=0x0):
    count = 0
    distrib = {}
    distrib_tab = {}

    gct_tab = i2notu32(LJ_T['TAB'])
    log('gct_tab={}'.format(gct_tab))

    for r in GCList(root):
        gco = gcref(r)
        gct = int(gco['gch']['gct'])
        n = distrib.setdefault(gct, 0) + 1
        distrib[gct] = n
        if gct == gct_tab:
            tabsize = int(gco['tab']['asize'])
            bound = map_size_to_bound(tabsize)
            n = distrib_tab.setdefault(bound, 0) + 1
            distrib_tab[bound] = n
        count += 1
        if not count % 10000:
            log('[{}]={} gct={}'.format(count, gco, gct))
        if count > 15000:
            break

    distrib_stat = []
    for gct in sorted(distrib.keys()):
        distrib_stat.append('{gct}: {num_gct}'.format(
            gct = typenames(i2notu32(gct)),
            num_gct = distrib[gct],
        ))
        if gct == gct_tab:
            lower_bound = 0
            tab_stat = []
            # for bound in distrib_tab_bounds:
            for bound in sorted(distrib_tab.keys()):
                log('bound={}'.format(bound))
                log('lower_bound={}'.format(lower_bound))
                # log('{}-{}'.format(lower_bound, bound))
                tab_stat.append('\t{}: {}'.format(
                    bound if lower_bound == bound else '{}-{}'.format(lower_bound, bound),
                    distrib_tab[bound],
                ))
                lower_bound = bound + 1

            distrib_stat.append('\tsizes:\n{}'.format(u'\t\n'.join(tab_stat)))
            print('\t\n'.join(tab_stat))
    return count, distrib_stat

def gclistlen(root, end=0x0):
    count = 0
    while(gcref(root) != end):
        if not count % 100000:
            log('count={} obj={}'.format(count, root))
        count += 1
        root = gcnext(root)
    return count

def gcringlen(root):
    if not gcref(root):
        return 0
    elif gcref(root) == gcref(gcnext(root)):
        return 1
    else:
        return 1 + gclistlen(gcnext(root), gcref(root))

gclen = {
    # 'root': gclistlen,
    'root': gcdistrib,
    # 'gray': gclistlen,
    # 'grayagain': gclistlen,
    # 'weak': gclistlen,
    # XXX: gc.mmudata is a ring-list.
    # 'mmudata': gcringlen,
}

# The generator that implements frame iterator.
# Every frame is represented as a tuple of framelink and frametop.
def frames(L):
    frametop = L['top']
    framelink = L['base'] - 1
    framelink_sentinel = frame_sentinel(L)
    while True:
        yield framelink, frametop
        frametop = framelink - (1 + LJ_FR2)
        if framelink <= framelink_sentinel:
            break
        framelink = frame_prev(framelink)

def lightudV(tv):
    if LJ_64:
        u = int(tv['u64'])
        # lightudseg macro expanded.
        seg = (u >> LJ_LIGHTUD_BITS_LO) & LIGHTUD_SEG_MASK
        segmap = mref('uint32_t *', G(L(None))['gc']['lightudseg'])
        # lightudlo macro expanded.
        return (int(segmap[seg]) << 32) | (u & LIGHTUD_LO_MASK)
    else:
        return gcval(tv['gcr'])

# Dumpers {{{

def dump_lj_tnil(tv):
    return 'nil'

def dump_lj_tfalse(tv):
    return 'false'

def dump_lj_ttrue(tv):
    return 'true'

def dump_lj_tlightud(tv):
    return 'light userdata @ {}'.format(strx64(lightudV(tv)))

def dump_lj_tstr(tv):
    return 'string {body} @ {address}'.format(
        body = strdata(gcval(tv['gcr'])),
        address = strx64(gcval(tv['gcr']))
    )

def dump_lj_tupval(tv):
    return 'upvalue @ {}'.format(strx64(gcval(tv['gcr'])))

def dump_lj_tthread(tv):
    return 'thread @ {}'.format(strx64(gcval(tv['gcr'])))

def dump_lj_tproto(tv):
    return 'proto @ {}'.format(strx64(gcval(tv['gcr'])))

def dump_lj_tfunc(tv):
    func = cast('struct GCfuncC *', gcval(tv['gcr']))
    ffid = func['ffid']

    if ffid == 0:
        pt = funcproto(func)
        return 'Lua function @ {addr}, {nupvals} upvalues, {chunk}:{line}'.format(
            addr = strx64(func),
            nupvals = int(func['nupvalues']),
            chunk = strdata(cast('GCstr *', gcval(pt['chunkname']))),
            line = pt['firstline']
        )
    elif ffid == 1:
        return 'C function @ {}'.format(strx64(func['f']))
    else:
        return 'fast function #{}'.format(int(ffid))

def dump_lj_ttrace(tv):
    trace = cast('struct GCtrace *', gcval(tv['gcr']))
    return 'trace {traceno} @ {addr}'.format(
        traceno = strx64(trace['traceno']),
        addr = strx64(trace)
    )

def dump_lj_tcdata(tv):
    return 'cdata @ {}'.format(strx64(gcval(tv['gcr'])))

def dump_lj_ttab(tv):
    table = cast('GCtab *', gcval(tv['gcr']))
    return 'table @ {gcr} (asize: {asize}, hmask: {hmask})'.format(
        gcr = strx64(table),
        asize = table['asize'],
        hmask = strx64(table['hmask']),
    )

def dump_lj_tudata(tv):
    return 'userdata @ {}'.format(strx64(gcval(tv['gcr'])))

def dump_lj_tnumx(tv):
    if tvisint(tv):
        return 'integer {}'.format(cast('int32_t', tv['i']))
    else:
        return 'number {}'.format(cast('double', tv['n']))

def dump_lj_invalid(tv):
    return 'not valid type @ {}'.format(strx64(gcval(tv['gcr'])))

# }}}

dumpers = {
    'LJ_TNIL': dump_lj_tnil,
    'LJ_TFALSE': dump_lj_tfalse,
    'LJ_TTRUE': dump_lj_ttrue,
    'LJ_TLIGHTUD': dump_lj_tlightud,
    'LJ_TSTR': dump_lj_tstr,
    'LJ_TUPVAL': dump_lj_tupval,
    'LJ_TTHREAD': dump_lj_tthread,
    'LJ_TPROTO': dump_lj_tproto,
    'LJ_TFUNC': dump_lj_tfunc,
    'LJ_TTRACE': dump_lj_ttrace,
    'LJ_TCDATA': dump_lj_tcdata,
    'LJ_TTAB': dump_lj_ttab,
    'LJ_TUDATA': dump_lj_tudata,
    'LJ_TNUMX': dump_lj_tnumx,
}

def dump_tvalue(tvalue):
    return dumpers.get(typenames(itypemap(tvalue)), dump_lj_invalid)(tvalue)

def dump_framelink_slot_address(fr):
    return '{}:{}'.format(fr - 1, fr) if LJ_FR2 \
        else '{}'.format(fr) + PADDING

def dump_framelink(L, fr):
    if fr == frame_sentinel(L):
        return '{addr} [S   ] FRAME: dummy L'.format(
            addr = dump_framelink_slot_address(fr),
        )
    return '{addr} [    ] FRAME: [{pp}] delta={d}, {f}'.format(
        addr = dump_framelink_slot_address(fr),
        pp = 'PP' if frame_ispcall(fr) else '{frname}{p}'.format(
            frname = frametypes(int(frame_type(fr))),
            p = 'P' if frame_typep(fr) & FRAME_P else ''
        ),
        d = cast('TValue *', fr) - cast('TValue *', frame_prev(fr)),
        f = dump_lj_tfunc(fr - LJ_FR2),
    )

def dump_stack_slot(L, slot, base=None, top=None):
    base = base or L['base']
    top = top or L['top']

    return '{addr}{padding} [ {B}{T}{M}] VALUE: {value}'.format(
        addr = strx64(slot),
        padding = PADDING,
        B = 'B' if slot == base else ' ',
        T = 'T' if slot == top else ' ',
        M = 'M' if slot == mref('TValue *', L['maxstack']) else ' ',
        value = dump_tvalue(slot),
    )

def dump_stack(L, base=None, top=None):
    base = base or L['base']
    top = top or L['top']
    stack = mref('TValue *', L['stack'])
    maxstack = mref('TValue *', L['maxstack'])
    red = 5 + 2 * LJ_FR2

    dump = [
        '{padding} Red zone: {nredslots: >2} slots {padding}'.format(
            padding = '-' * len(PADDING),
            nredslots = red,
        ),
    ]
    dump.extend([
        dump_stack_slot(L, maxstack + offset, base, top)
            for offset in range(red, 0, -1)
    ])
    dump.extend([
        '{padding} Stack: {nstackslots: >5} slots {padding}'.format(
            padding = '-' * len(PADDING),
            nstackslots = int((tou64(maxstack) - tou64(stack)) >> 3),
        ),
        dump_stack_slot(L, maxstack, base, top),
        '{start}:{end} [    ] {nfreeslots} slots: Free stack slots'.format(
            start = strx64(top + 1),
            end = strx64(maxstack - 1),
            nfreeslots = int((tou64(maxstack) - tou64(top) - 8) >> 3),
        ),
    ])

    for framelink, frametop in frames(L):
        # Dump all data slots in the (framelink, top) interval.
        dump.extend([
            dump_stack_slot(L, framelink + offset, base, top)
                for offset in range(frametop - framelink, 0, -1)
        ])
        # Dump frame slot (2 slots in case of GC64).
        dump.append(dump_framelink(L, framelink))

    return '\n'.join(dump)

def dump_gc(g):
    gc = g['gc']
    stats = [ '{key}: {value}'.format(key = f, value = gc[f]) for f in (
        'total', 'threshold', 'debt', 'estimate', 'stepmul', 'pause'
    ) ]

    stats += [ 'sweepstr: {sweepstr}/{strmask}'.format(
        sweepstr = gc['sweepstr'],
        # String hash mask (size of hash table - 1).
        strmask = g['strmask'] + 1,
    ) ]

    # stats += [ '{key}: {number} objects'.format(
    #     key = stat,
    #     number = handler(gc[stat])
    # ) for stat, handler in gclen.items() ]

    for stat, handler in gclen.items():
        number, distrib = handler(gc[stat])
        stats.append('{key}: {number} objects:\n\t{distrib}'.format(
            key = stat,
            number = number,
            distrib = '\n\t'.join(distrib),
        ))

    return '\n'.join(map(lambda s: '\t' + s, stats))


class LJBase(gdb.Command):

    def __init__(self, name):
        # XXX Fragile: though the command initialization looks like a crap but
        # it respects both Python 2 and Python 3.
        gdb.Command.__init__(self, name, gdb.COMMAND_DATA)
        gdb.write('{} command initialized\n'.format(name))

class LJDumpArch(LJBase):
    '''
lj-arch

The command requires no args and dumps values of LJ_64 and LJ_GC64
compile-time flags. These values define the sizes of host and GC
pointers respectively.
    '''

    def invoke(self, arg, from_tty):
        gdb.write(
            'LJ_64: {LJ_64}, LJ_GC64: {LJ_GC64}, LJ_DUALNUM: {LJ_DUALNUM}\n'
            .format(
                LJ_64 = LJ_64,
                LJ_GC64 = LJ_GC64,
                LJ_DUALNUM = LJ_DUALNUM
            )
        )

class LJDumpTValue(LJBase):
    '''
lj-tv <TValue *>

The command receives a pointer to <tv> (TValue address) and dumps
the type and some info related to it.

* LJ_TNIL: nil
* LJ_TFALSE: false
* LJ_TTRUE: true
* LJ_TLIGHTUD: light userdata @ <gcr>
* LJ_TSTR: string <string payload> @ <gcr>
* LJ_TUPVAL: upvalue @ <gcr>
* LJ_TTHREAD: thread @ <gcr>
* LJ_TPROTO: proto @ <gcr>
* LJ_TFUNC: <LFUNC|CFUNC|FFUNC>
  <LFUNC>: Lua function @ <gcr>, <nupvals> upvalues, <chunk:line>
  <CFUNC>: C function <mcode address>
  <FFUNC>: fast function #<ffid>
* LJ_TTRACE: trace <traceno> @ <gcr>
* LJ_TCDATA: cdata @ <gcr>
* LJ_TTAB: table @ <gcr> (asize: <asize>, hmask: <hmask>)
* LJ_TUDATA: userdata @ <gcr>
* LJ_TNUMX: number <numeric payload>

Whether the type of the given address differs from the listed above, then
error message occurs.
    '''

    def invoke(self, arg, from_tty):
        tv = cast('TValue *', parse_arg(arg))
        gdb.write('{}\n'.format(dump_tvalue(tv)))

class LJDumpString(LJBase):
    '''
lj-str <GCstr *>

The command receives a <gcr> of the corresponding GCstr object and dumps
the payload, size in bytes and hash.

*Caveat*: Since Python 2 provides no native Unicode support, the payload
is replaced with the corresponding error when decoding fails.
    '''

    def invoke(self, arg, from_tty):
        string = cast('GCstr *', parse_arg(arg))
        gdb.write("String: {body} [{len} bytes] with hash {hash}\n".format(
            body = strdata(string),
            hash = strx64(string['hash']),
            len = string['len'],
        ))

class LJDumpTable(LJBase):
    '''
lj-tab <GCtab *>

The command receives a GCtab adress and dumps the table contents:
* Metatable address whether the one is set
* Array part <asize> slots:
  <aslot ptr>: [<index>]: <tv>
* Hash part <hsize> nodes:
  <hnode ptr>: { <tv> } => { <tv> }; next = <next hnode ptr>
    '''

    def invoke(self, arg, from_tty):
        t = cast('GCtab *', parse_arg(arg))
        array = mref('TValue *', t['array'])
        nodes = mref('struct Node *', t['node'])
        mt = gcval(t['metatable'])
        capacity = {
            'apart': int(t['asize']),
            'hpart': int(t['hmask'] + 1) if t['hmask'] > 0 else 0
        }

        if mt != 0:
            gdb.write('Metatable detected: {}\n'.format(strx64(mt)))

        gdb.write('Array part: {} slots\n'.format(capacity['apart']))
        for i in range(capacity['apart']):
            slot = array + i
            gdb.write('{ptr}: [{index}]: {value}\n'.format(
                ptr = slot,
                index = i,
                value = dump_tvalue(slot)
            ))

        gdb.write('Hash part: {} nodes\n'.format(capacity['hpart']))
        # See hmask comment in lj_obj.h
        for i in range(capacity['hpart']):
            node = nodes + i
            gdb.write('{ptr}: {{ {key} }} => {{ {val} }}; next = {n}\n'.format(
                ptr = node,
                key = dump_tvalue(node['key']),
                val= dump_tvalue(node['val']),
                n = mref('struct Node *', node['next'])
            ))

class LJDumpStack(LJBase):
    '''
lj-stack [<lua_State *>]

The command receives a lua_State address and dumps the given Lua
coroutine guest stack:

<slot ptr> [<slot attributes>] <VALUE|FRAME>

* <slot ptr>: guest stack slot address
* <slot attributes>:
  - S: Bottom of the stack (the slot L->stack points to)
  - B: Base of the current guest frame (the slot L->base points to)
  - T: Top of the current guest frame (the slot L->top points to)
  - M: Last slot of the stack (the slot L->maxstack points to)
* <VALUE>: see help lj-tv for more info
* <FRAME>: framelink slot differs from the value slot: it contains info
  related to the function being executed within this guest frame, its
  type and link to the parent guest frame
  [<frame type>] delta=<slots in frame>, <lj-tv for LJ_TFUNC slot>
  - <frame type>:
    + L:  VM performs a call as a result of bytecode execution
    + C:  VM performs a call as a result of lj_vm_call
    + M:  VM performs a call to a metamethod as a result of bytecode
          execution
    + V:  Variable-length frame for storing arguments of a variadic
          function
    + CP: Protected C frame
    + PP: VM performs a call as a result of executinig pcall or xpcall

If L is ommited the main coroutine is used.
    '''

    def invoke(self, arg, from_tty):
        gdb.write('{}\n'.format(dump_stack(L(parse_arg(arg)))))

class LJState(LJBase):
    '''
lj-state
The command requires no args and dumps current VM and GC states
* VM state: <INTERP|C|GC|EXIT|RECORD|OPT|ASM|TRACE>
* GC state: <PAUSE|PROPAGATE|ATOMIC|SWEEPSTRING|SWEEP|FINALIZE|LAST>
* JIT state: <IDLE|ACTIVE|RECORD|START|END|ASM|ERR>
    '''

    def invoke(self, arg, from_tty):
        g = G(L(None))
        gdb.write('{}\n'.format('\n'.join(
            map(lambda t: '{} state: {}'.format(*t), {
                'VM': vm_state(g),
                'GC': gc_state(g),
                'JIT': jit_state(g),
            }.items())
        )))

class LJGC(LJBase):
    '''
lj-gc

The command requires no args and dumps current GC stats:
* total: <total number of allocated bytes in GC area>
* threshold: <limit when gc step is triggered>
* debt: <how much GC is behind schedule>
* estimate: <estimate of memory actually in use>
* stepmul: <incremental GC step granularity>
* pause: <pause between successive GC cycles>
* sweepstr: <sweep position in string table>
* root: <number of all collectable objects>
* gray: <number of gray objects>
* grayagain: <number of objects for atomic traversal>
* weak: <number of weak tables (to be cleared)>
* mmudata: <number of udata|cdata to be finalized>
    '''

    def invoke(self, arg, from_tty):
        g = G(L(None))
        gdb.write('GC stats: {state}\n{stats}\n'.format(
            state = gc_state(g),
            stats = dump_gc(g)
        ))

def init(commands):
    global LJ_64, LJ_GC64, LJ_FR2, LJ_DUALNUM, LJ_TISNUM, PADDING

    # XXX Fragile: though connecting the callback looks like a crap but it
    # respects both Python 2 and Python 3 (see #4828).
    def connect(callback):
        if LEGACY:
            global CONNECTED
            CONNECTED = True
        gdb.events.new_objfile.connect(callback)

    # XXX Fragile: though disconnecting the callback looks like a crap but it
    # respects both Python 2 and Python 3 (see #4828).
    def disconnect(callback):
        if LEGACY:
            global CONNECTED
            if not CONNECTED:
                return
            CONNECTED = False
        gdb.events.new_objfile.disconnect(callback)

    try:
        # Try to remove the callback at first to not append duplicates to
        # gdb.events.new_objfile internal list.
        disconnect(load)
    except:
        # Callback is not connected.
        pass

    try:
        # Detect whether libluajit objfile is loaded.
        gdb.parse_and_eval('luaJIT_setmode')
    except:
        gdb.write('luajit-gdb.py initialization is postponed '
                  'until libluajit objfile is loaded\n')
        # Add a callback to be executed when the next objfile is loaded.
        connect(load)
        return

    try:
        LJ_64 = str(gdb.parse_and_eval('IRT_PTR')) == 'IRT_P64'
        LJ_FR2 = LJ_GC64 = str(gdb.parse_and_eval('IRT_PGC')) == 'IRT_P64'
        LJ_DUALNUM = gdb.lookup_global_symbol('lj_lib_checknumber') is not None
    except:
        gdb.write('luajit-gdb.py failed to load: '
                  'no debugging symbols found for libluajit\n')
        return

    for name, command in commands.items():
        command(name)

    PADDING = ' ' * len(':' + hex((1 << (47 if LJ_GC64 else 32)) - 1))
    LJ_TISNUM = 0xfffeffff if LJ_64 and not LJ_GC64 else LJ_T['NUMX']

    gdb.write('luajit-gdb.py is successfully loaded\n')

def load(event=None):
    init({
        'lj-arch': LJDumpArch,
        'lj-tv': LJDumpTValue,
        'lj-str': LJDumpString,
        'lj-tab': LJDumpTable,
        'lj-stack': LJDumpStack,
        'lj-state': LJState,
        'lj-gc': LJGC,
    })

load(None)
