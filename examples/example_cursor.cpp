#include "Process/CProcess.hpp"

using namespace Azoth;

// ----------------------------------------------------------------------------- 
// Fake remote-memory structures 
// -----------------------------------------------------------------------------

struct Value {
    uint64_t data;
};

struct Object
{
    BYTE pad_0000[0x20];
    Value* value;
};

struct Container
{
    BYTE pad_0000[0x100];
    Object* object;
};

static_assert(offsetof(Object, value) == 0x20);
static_assert(offsetof(Container, object) == 0x100);

// ----------------------------------------------------------------------------- 
// Example 
// -----------------------------------------------------------------------------

int main()
{
    CProcess process(Platform::createDefaultLayer());

    // Initialize internal state
    if (!process.initialize())
        return -1;

    // Attach to the process
    if (!process.attach(Platform::getPID()))
        return -1;

    std::cout << "Attached to process\n";

    auto& memory = process.getMemory();


    // -------------------------------------------------------------------------
    // Create some local data and treat it as remote memory.
    // -------------------------------------------------------------------------

    Value testValue{ 0xDEADBEEFDEADBEEF };

    Object testObject{};
    testObject.value = &testValue;

    Container testContainer{};
    testContainer.object = &testObject;

    Address containerAddr = Address::fromPtr(&testContainer);

    // -------------------------------------------------------------------------
    // Pointer chain
    //
    // Container
    //   +0x100 -> Object
    //                 +0x20 -> Value
    // -------------------------------------------------------------------------

    // Conventional approach: every read and intermediate address has to be
    // handled explicitly.
    Address objectAddr = memory.read<Address>(containerAddr + 0x100);

    Address valueAddr = memory.read<Address>(objectAddr + 0x20);

    Value conventionalValue{};
    memory.read<Value>(valueAddr, conventionalValue);

    // AddressCursor: the operations directly describe the pointer chain.
    std::optional<Value> cursorValue = memory.cursor(containerAddr)
        .add(0x100)       // Container::object
        .read8()          // Follow Object*
        .add(0x20)        // Object::value
        .read8()          // Follow Value*
        .read<Value>();   // Read the Value

    assert(cursorValue.has_value() && cursorValue->data == conventionalValue.data);

    std::cout << "Pointer chain:\n";
    std::cout << "  Conventional: 0x"
              << std::hex << conventionalValue.data << '\n';
    std::cout << "  Cursor:       0x"
              << std::hex << cursorValue.value().data << '\n';


    // -------------------------------------------------------------------------
    // RIP-relative address
    //
    // Simulate:
    //
    //     mov rax, [rip + displacement]
    //
    //     48 8B 05 XX XX XX XX
    //
    // The 4-byte displacement starts at offset 3 and is relative to the
    // address immediately following the instruction.
    // -------------------------------------------------------------------------

    BYTE instruction[7] =
    {
        0x48, 0x8B, 0x05,
        0x00, 0x00, 0x00, 0x00
    };

    Address instructionAddr = Address::fromPtr(instruction);
    Address targetAddr = Address::fromPtr(&testValue);

    // Calculate the displacement required to make the instruction point to testValue.
    int32_t displacement = static_cast<int32_t>(
        targetAddr - (instructionAddr + sizeof(instruction))
    );

    std::memcpy(instruction + 3, &displacement, sizeof(displacement));

    // Conventional approach: read the displacement and manually calculate
    // the address relative to the end of the instruction.
    int32_t conventionalDisplacement = 0;
    memory.read(
        instructionAddr + 3,
        conventionalDisplacement
    );

    Address conventionalTarget =
        instructionAddr
        + sizeof(instruction)
        + conventionalDisplacement;

    Value conventionalRelativeValue{};
    memory.read<Value>(
        conventionalTarget,
        conventionalRelativeValue
    );

    // AddressCursor: resolve the relative address directly.
    std::optional<Value> cursorRelativeValue = memory.cursor(instructionAddr)
        .readRel(3, 7)
        .read<Value>();

    assert(cursorRelativeValue.has_value() && conventionalRelativeValue.data == cursorRelativeValue.value().data);

    std::cout << "\nRIP-relative address:\n";
    std::cout << "  Conventional: 0x"
              << conventionalRelativeValue.data << '\n';
    std::cout << "  Cursor:       0x"
              << cursorRelativeValue.value().data << '\n';


    // -------------------------------------------------------------------------
    // AddressCursor can also be used directly on APIs that already return one.
    // -------------------------------------------------------------------------

    auto& scanner = process.getScanner();

    // Example:
    //
    // uint32_t value = scanner
    //     .signatureScanEx(Pattern("48 8B 05 ? ? ? ?"))
    //     .readRel(3)
    //     .add(0x10)
    //     .read<uint32_t>();
    //
    // The scanner result is already an AddressCursor, so no explicit cursor
    // construction is necessary.


    std::cout << "\nAll AddressCursor examples succeeded.\n";
}