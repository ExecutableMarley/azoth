#include "../Process/CProcess.hpp"

using namespace Azoth;

int main()
{
    CProcess process(Platform::createDefaultLayer());

    if (!process.initialize())
        return -1;

    if (!process.attach(Platform::getPID()))
        return -1;

    std::cout << "Attached to process\n";

    auto& symbolModule = process.getSymbols();
    if (!symbolModule.refreshModuleCache())
        return -1;

    std::cout << "Cached modules: " << symbolModule.getModuleCount() << "\n";

    ProcessImage selectedImage;
    ModuleEntryHandle selectedHandle;
    ImageSymbol sampleSymbol;

    // Find first module with symbols
    for (size_t index = 0; index < symbolModule.getModuleCount(); ++index)
    {
        ModuleEntryHandle handle = symbolModule.getModuleHandleByIndex(index);
        ProcessImage image;

        if (!symbolModule.getModuleByHandle(handle, image))
            continue;

        std::cout << "Cached image: " << image << "\n";

        auto moduleSymbols = symbolModule.getSymbols(handle);
        if (moduleSymbols.empty())
            continue;

        selectedImage = image;
        selectedHandle = handle;
        sampleSymbol = moduleSymbols.front();
        break;
    }

    if (!selectedHandle.valid())
    {
        std::cout << "No cached module symbols are available\n";
        return 0;
    }

    std::cout << "Using symbol " << sampleSymbol.name
              << " at 0x" << std::hex << sampleSymbol.address << std::dec
              << " in " << selectedImage.name << "\n";

    // Resolve by module and symbol name.
    ImageSymbol nameMatch;
    if (symbolModule.findSymbolByName(selectedImage.name, sampleSymbol.name, nameMatch))
    {
        std::cout << "Found by name at 0x" << std::hex << nameMatch.address << std::dec << "\n";
    }

    // Resolve by address, allowing the module handle to be found automatically.
    ImageSymbol addressMatch;
    if (symbolModule.findSymbolByAddress(sampleSymbol.address, true, addressMatch))
    {
        std::cout << "Found by exact address: " << addressMatch.name << "\n";
    }

    // Reuse a module handle when resolving multiple symbols within one module.
    ModuleEntryHandle handleByName = symbolModule.getModuleHandleByName(selectedImage.name);
    ImageSymbol focusedNameMatch;
    if (symbolModule.findSymbolByName(handleByName, sampleSymbol.name, focusedNameMatch))
    {
        std::cout << "Found by name with module handle at 0x"
                  << std::hex << focusedNameMatch.address << std::dec << "\n";
    }

    ModuleEntryHandle handleByAddress = symbolModule.getModuleHandleByAddr(sampleSymbol.address);
    ImageSymbol focusedAddressMatch;
    if (symbolModule.findSymbolByAddress(handleByAddress, sampleSymbol.address, true, focusedAddressMatch))
    {
        std::cout << "Found by exact address with module handle: "
                  << focusedAddressMatch.name << "\n";
    }

    uint64_t offset = 0;
    symbolModule.resolveModule(sampleSymbol.address, selectedImage, offset);

    symbolModule.resolveSymbol(sampleSymbol.address, true, sampleSymbol, offset);

    return 0;
}