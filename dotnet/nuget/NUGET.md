# Creating a NuGet package

You can create a NuGet package that you can use to easily add Microsoft SEAL capabilities to all
of your .NET projects. The package only supports the platform that you create it on.

You will need to do the following:
1. Compile the SEAL_C library with CMake, with ZLIB and Zstandard enabled.
1. Compile the .NET library and create the NuGet package with the .NET SDK.
1. Add NuGet package reference to your .NET projects.

The commands to compile the libraries and create the NuGet package are the following:

````
cmake -S . -B build -DSEAL_BUILD_SEAL_C=ON -DSEAL_USE_ZLIB=ON -DSEAL_USE_ZSTD=ON
cmake --build build --config Release --target sealc
dotnet pack build/dotnet/src -c Release -p:PackConfig=Release -o build/nuget
````

After the package is created, copy it from `build/nuget` to your local NuGet package directory.

To add a reference to the NuGet package, you will need to configure Visual Studio so it can find
packages in this known location. In Microsoft Visual Studio 2026, for example, you can:
1. Select the menu option `Tools / Options...`
2. On the left pane of the Options dialog, navigate to `NuGet Package Manager / Package Sources`
3. On the right pane of the Options dialog, add a new package source that points to the directory
   where you copied the NuGet package.

After this, you should be able to add a reference to this package in your own .NET project. After
creating or opening your project in Visual Studio, you can right click on the project in the
Solution Explorer window, and select `Manage NuGet packages...`. In the window that appears
you will be able to select the `Microsoft.Research.SEALNet` NuGet package to add to your project.
