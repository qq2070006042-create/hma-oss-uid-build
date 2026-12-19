#pragma once
#include <link.h>
#include <elf.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <limits>
#include <array>

namespace hma_uid {
// Temporary data-slot hook. No /proc/maps scan, file read or framework RPC.
// Only native pointer-sized RELA/JUMP_SLOT entries in the anchor image are supported.
class RuntimePrctlHook {
    struct Slot { uintptr_t* address=nullptr;uintptr_t previous=0;int protection=0;bool changed=false; };
    std::array<Slot,8> slots_{};
    size_t count_=0;
    uintptr_t replacement_=0;
    bool uncertain_=false;
    struct Image {
        uintptr_t base;const ElfW(Phdr)* headers;size_t count;
        bool contains(uintptr_t address,size_t bytes,ElfW(Word) flags=PF_R) const noexcept {
            if(bytes>UINTPTR_MAX-address)return false;
            for(size_t i=0;i<count;i++){
                const auto& h=headers[i];
                if(h.p_type!=PT_LOAD||(h.p_flags&flags)!=flags||h.p_vaddr>UINTPTR_MAX-base)continue;
                const uintptr_t start=base+h.p_vaddr;
                if(h.p_memsz<=UINTPTR_MAX-start&&address>=start&&address+bytes<=start+h.p_memsz)return true;
            }
            return false;
        }
        uintptr_t pointer(ElfW(Addr) raw,size_t size) const noexcept {
            if(contains(raw,size))return raw;
            if(raw<=UINTPTR_MAX-base&&contains(base+raw,size))return base+raw;
            return 0;
        }
        int protection(uintptr_t address,size_t page) const noexcept {
            int result=0;
            for(size_t i=0;i<count;i++){
                const auto& h=headers[i];
                if(h.p_vaddr>UINTPTR_MAX-base)continue;
                const uintptr_t start=base+h.p_vaddr;
                if(h.p_memsz>UINTPTR_MAX-start)continue;
                if(h.p_type==PT_LOAD && address>=start && address<start+h.p_memsz){
                    if(h.p_flags&PF_R)result|=PROT_READ;
                    if(h.p_flags&PF_W)result|=PROT_WRITE;
                    if(h.p_flags&PF_X)result|=PROT_EXEC;
                }
            }
            for(size_t i=0;i<count;i++){
                const auto& h=headers[i];
                if(h.p_type!=PT_GNU_RELRO||h.p_vaddr>UINTPTR_MAX-base)continue;
                const uintptr_t begin=(base+h.p_vaddr)&~uintptr_t(page-1);
                const uintptr_t finish=base+h.p_vaddr+h.p_memsz;
                if(address>=begin&&address<finish)result&=~PROT_WRITE;
            }
            return result;
        }
    };
    bool collect(const Image& image) noexcept {
        const ElfW(Dyn)* dyn=nullptr;size_t entries=0;
        for(size_t i=0;i<image.count;i++)if(image.headers[i].p_type==PT_DYNAMIC){
            const auto& h=image.headers[i];
            if(h.p_vaddr>UINTPTR_MAX-image.base)return false;
            const uintptr_t p=image.base+h.p_vaddr;
            if(!image.contains(p,h.p_memsz))return false;
            dyn=reinterpret_cast<const ElfW(Dyn)*>(p);entries=h.p_memsz/sizeof(*dyn);break;
        }
        if(!dyn||entries>16384)return false;
        ElfW(Addr) symraw=0,strraw=0,relraw=0;size_t strsz=0,relsz=0;
        size_t syment=sizeof(ElfW(Sym));bool rela=false,terminated=false;
        for(size_t i=0;i<entries;i++){
            const auto& d=dyn[i];
            if(d.d_tag==DT_NULL){terminated=true;break;}
            switch(d.d_tag){
                case DT_SYMTAB:symraw=d.d_un.d_ptr;break;
                case DT_STRTAB:strraw=d.d_un.d_ptr;break;
                case DT_STRSZ:strsz=d.d_un.d_val;break;
                case DT_SYMENT:syment=d.d_un.d_val;break;
                case DT_JMPREL:relraw=d.d_un.d_ptr;break;
                case DT_PLTRELSZ:relsz=d.d_un.d_val;break;
                case DT_PLTREL:rela=d.d_un.d_val==DT_RELA;break;
            }
        }
        if(!terminated||!rela||syment!=sizeof(ElfW(Sym))||!strsz||strsz>(1u<<24)||
           !relsz||relsz>(1u<<24)||relsz%sizeof(ElfW(Rela)))return false;
        const uintptr_t sym=image.pointer(symraw,sizeof(ElfW(Sym)));
        const uintptr_t str=image.pointer(strraw,strsz),rel=image.pointer(relraw,relsz);
        if(!sym||!str||!rel)return false;
        const auto* table=reinterpret_cast<const ElfW(Rela)*>(rel);
        const size_t page=size_t(getpagesize());
        if(!page||(page&(page-1)))return false;
        for(size_t i=0;i<relsz/sizeof(*table);i++){
            const auto& item=table[i];
#if defined(__aarch64__)
            constexpr uint32_t jump_slot=R_AARCH64_JUMP_SLOT;
#elif defined(__x86_64__)
            constexpr uint32_t jump_slot=R_X86_64_JUMP_SLOT;
#else
            return false;
#endif
            if(ELF64_R_TYPE(item.r_info)!=jump_slot)continue;
            const size_t index=ELF64_R_SYM(item.r_info);
            if(index>(UINTPTR_MAX-sym)/sizeof(ElfW(Sym)))return false;
            const uintptr_t addr=sym+index*sizeof(ElfW(Sym));
            if(!image.contains(addr,sizeof(ElfW(Sym))))return false;
            const auto& symbol=*reinterpret_cast<const ElfW(Sym)*>(addr);
            if(symbol.st_name>=strsz)return false;
            const char* name=reinterpret_cast<const char*>(str+symbol.st_name);
            constexpr char target[]="prctl";
            if(strsz-symbol.st_name<sizeof(target)||memcmp(name,target,sizeof(target)))continue;
            if(item.r_offset>UINTPTR_MAX-image.base)return false;
            const uintptr_t value=image.base+item.r_offset;
            if(value%alignof(uintptr_t)||!image.contains(value,sizeof(uintptr_t)))return false;
            const int prot=image.protection(value,page);
            if(!(prot&PROT_READ)||(prot&PROT_EXEC)||count_==slots_.size())return false;
            auto* pointer=reinterpret_cast<uintptr_t*>(value);
            const uintptr_t previous=__atomic_load_n(pointer,__ATOMIC_ACQUIRE);
            if(!previous||(count_&&slots_[0].previous!=previous))return false;
            slots_[count_++]={pointer,previous,prot,false};
        }
        return count_!=0;
    }
    bool store(Slot& slot,uintptr_t from,uintptr_t to) noexcept {
        const size_t page=size_t(getpagesize());
        auto* start=reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(slot.address)&~uintptr_t(page-1));
        if(mprotect(start,page,slot.protection|PROT_WRITE))return false;
        const bool changed=__atomic_compare_exchange_n(slot.address,&from,to,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
        if(changed)slot.changed=(to==replacement_);
        if(mprotect(start,page,slot.protection)){uncertain_=true;return false;}
        return changed;
    }
public:
    bool install(void* anchor,void* replacement,void** backup) noexcept {
        if(!anchor||!replacement||!backup||count_)return false;
        struct Find {uintptr_t anchor;Image image{};bool found=false;} search{reinterpret_cast<uintptr_t>(anchor)};
        dl_iterate_phdr(+[](dl_phdr_info* info,size_t,void* data)->int{
            auto& state=*static_cast<Find*>(data);
            Image image{info->dlpi_addr,info->dlpi_phdr,info->dlpi_phnum};
            if(!image.contains(state.anchor,1,PF_R|PF_X))return 0;
            state.image=image;state.found=true;return 1;
        },&search);
        if(!search.found||!collect(search.image)){count_=0;return false;}
        replacement_=reinterpret_cast<uintptr_t>(replacement);
        *backup=reinterpret_cast<void*>(slots_[0].previous); // Publish original before callback visibility.
        for(size_t i=0;i<count_;i++)if(!store(slots_[i],slots_[i].previous,replacement_)){
            restore();return false;
        }
        return true;
    }
    bool restore() noexcept {
        bool safe=!uncertain_;
        for(size_t i=0;i<count_;i++){
            auto& slot=slots_[i];
            if(!slot.changed)continue;
            // A later owner may chain through this callback. Preserve it and keep our DSO resident.
            if(!store(slot,replacement_,slot.previous))safe=false;
        }
        return safe;
    }
    bool must_stay_loaded() const noexcept {
        if(uncertain_)return true;
        for(size_t i=0;i<count_;i++)if(slots_[i].changed)return true;
        return false;
    }
};
}
